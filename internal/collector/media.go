package collector

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Аудио и видео: два независимых способа узнать, что идёт звонок или трансляция.
//
//  1. Камера и микрофон самого компьютера. Агент спрашивает у ОС, работают ли
//     они сейчас (sensors_darwin.go). Имя приложения у микрофона macOS 14+
//     отдаёт, у камеры нет: там показываем приложения, которые одновременно
//     пишут звук, и помечаем это как догадку.
//  2. Аудио- и видеопоток по сети. Звонки и трансляции это долгий ровный поток
//     UDP (RTP), обычно с известными портами (STUN/TURN, Zoom, AirPlay). Его
//     видно по замерам соединений, а с захватом пакетов (sudo) ещё и по
//     заголовкам RTP.

// SensorState это камера или микрофон.
type SensorState struct {
	On        bool      `json:"on"`
	Since     time.Time `json:"since,omitzero"`
	Apps      []string  `json:"apps"`      // кто пользуется
	AppsGuess bool      `json:"appsGuess"` // имена не от ОС, а догадка
	Devices   []string  `json:"devices"`   // какие именно устройства включены
}

// MediaStream это обнаруженный аудио- или видеопоток по сети.
type MediaStream struct {
	App        string    `json:"app"`
	Process    string    `json:"process"`
	PID        int       `json:"pid"`
	Proto      string    `json:"proto"`
	LocalPort  string    `json:"localPort"`
	RemoteAddr string    `json:"remoteAddr"`
	RemotePort string    `json:"remotePort"`
	Site       string    `json:"site,omitempty"`
	Scope      string    `json:"scope"`
	Interface  string    `json:"interface"`
	Kind       string    `json:"kind"`     // call, airplay, broadcast, stream
	Media      string    `json:"media"`    // audio, video
	Protocol   string    `json:"protocol"` // RTP, AirPlay, STUN/TURN, ...
	RTP        bool      `json:"rtp"`      // заголовки RTP видел захват пакетов
	Dir        string    `json:"dir"`      // send, recv, both
	RxBps      float64   `json:"rxBps"`
	TxBps      float64   `json:"txBps"`
	Since      time.Time `json:"since"`
}

// MediaInfo это ответ /api/media.
type MediaInfo struct {
	SensorsSupported bool          `json:"sensorsSupported"`
	SensorsError     string        `json:"sensorsError,omitempty"`
	MicAppsSupported bool          `json:"micAppsSupported"` // ОС умеет назвать приложение у микрофона
	Camera           SensorState   `json:"camera"`
	Mic              SensorState   `json:"mic"`
	Streams          []MediaStream `json:"streams"`
	RTPCheck         bool          `json:"rtpCheck"` // захват включён, RTP проверяется по заголовкам
}

// sensorReading это сырой ответ ОС о камере и микрофоне.
type sensorReading struct {
	CameraOn, MicOn     bool
	CameraDevs, MicDevs []string
	MicApps             []string
	MicAppsKnown        bool // ОС отдала список процессов (macOS 14.2+)
	Err                 error
}

const (
	sensorEvery  = 2 * time.Second
	streamAfter  = 6 * time.Second  // столько поток должен идти ровно
	streamGap    = 3 * time.Second  // короткие провалы не прерывают поток
	streamWindow = 4 * time.Second  // по этому отрезку считаем скорость
	streamForget = 20 * time.Second // поток пропал: держим в списке ещё немного
	streamMinBps = 4000             // 32 кбит/с: меньше не бывает даже у голоса
	streamMinPps = 15               // голос идёт пакетами каждые 20–60 мс
	mediaQuiet   = 10 * time.Minute // не повторять уведомление о том же
)

// mediaState живёт в Collector: монитор пишет, страница читает.
type mediaState struct {
	mu      sync.Mutex
	info    MediaInfo
	streams *streamWatch
	sensors *sensorWatch
}

// Media возвращает текущее состояние камеры, микрофона и потоков.
func (c *Collector) Media() MediaInfo {
	m := &c.media
	m.mu.Lock()
	defer m.mu.Unlock()
	res := m.info
	res.SensorsSupported = sensorsSupported
	res.RTPCheck = captureEnabled()
	for _, l := range []*[]string{&res.Camera.Apps, &res.Camera.Devices, &res.Mic.Apps, &res.Mic.Devices} {
		if *l == nil {
			*l = []string{} // в JSON массив, а не null
		}
	}
	res.Streams = []MediaStream{}
	if m.streams != nil {
		res.Streams = m.streams.list()
	}
	return res
}

// observeStreams учитывает замер соединений и возвращает события о новых потоках.
func (c *Collector) observeStreams(now time.Time, conns []Connection) []store.Event {
	m := &c.media
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.streams == nil {
		m.streams = newStreamWatch()
	}
	return m.streams.add(now, conns, rtpFlow)
}

// observeSensors учитывает ответ ОС и возвращает события о включении.
func (c *Collector) observeSensors(now time.Time, r sensorReading) []store.Event {
	m := &c.media
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sensors == nil {
		m.sensors = &sensorWatch{muted: map[string]time.Time{}}
	}
	events := m.sensors.add(now, r)
	m.info.Camera, m.info.Mic = m.sensors.camera, m.sensors.mic
	m.info.MicAppsSupported = r.MicAppsKnown
	m.info.SensorsError = ""
	if r.Err != nil {
		m.info.SensorsError = r.Err.Error()
	}
	return events
}

// ---------- камера и микрофон ----------

type sensorWatch struct {
	camera, mic SensorState
	muted       map[string]time.Time // "camera|Zoom" -> до какого времени молчать
}

func (w *sensorWatch) add(now time.Time, r sensorReading) []store.Event {
	if r.Err != nil && !r.CameraOn && !r.MicOn {
		return nil // ОС не ответила: состояние не меняем
	}
	micApps := slices.Clone(r.MicApps)
	slices.Sort(micApps)
	micApps = slices.Compact(micApps)
	mic := SensorState{On: r.MicOn || len(micApps) > 0, Apps: micApps, Devices: r.MicDevs}
	cam := SensorState{On: r.CameraOn, Devices: r.CameraDevs}
	if cam.On {
		// Камеру macOS не подписывает. Почти всегда её включает то же
		// приложение, что пишет звук: звонок, запись экрана, браузер.
		cam.Apps, cam.AppsGuess = micApps, true
	}
	var res []store.Event
	if e := w.update(&w.camera, cam, now, "camera", "Включена камера"); e != nil {
		res = append(res, *e)
	}
	if e := w.update(&w.mic, mic, now, "mic", "Включён микрофон"); e != nil {
		res = append(res, *e)
	}
	return res
}

func (w *sensorWatch) update(cur *SensorState, next SensorState, now time.Time, kind, title string) *store.Event {
	was, prevApps, since := cur.On, cur.Apps, cur.Since
	*cur = next
	if !next.On {
		return nil
	}
	cur.Since = now
	if was {
		cur.Since = since
	}
	// Уведомляем о включении и о новом приложении у уже включённого датчика.
	fresh := !was
	for _, a := range next.Apps {
		if !slices.Contains(prevApps, a) {
			fresh = true
		}
	}
	for k, t := range w.muted {
		if now.After(t) {
			delete(w.muted, k)
		}
	}
	key := kind + "|" + strings.Join(next.Apps, ",")
	if !fresh || now.Before(w.muted[key]) {
		return nil
	}
	w.muted[key] = now.Add(time.Minute) // датчик может мигать при смене устройства
	text := "Приложение: " + strings.Join(next.Apps, ", ")
	switch {
	case len(next.Apps) == 0:
		text = "Какое приложение, ОС не сообщает"
	case next.AppsGuess:
		text = "Вероятно: " + strings.Join(next.Apps, ", ")
	}
	if len(next.Devices) > 0 {
		text += " · " + strings.Join(next.Devices, ", ")
	}
	var d *store.EventDetails
	if len(next.Apps) == 1 && !next.AppsGuess {
		d = &store.EventDetails{App: next.Apps[0]}
	}
	return &store.Event{Time: now, Kind: kind, Title: title, Text: text, Details: d}
}

// ---------- поток по сети ----------

type streamWatch struct {
	flows map[string]*mediaFlow
	muted map[string]time.Time // программа -> до какого времени молчать
}

type flowSample struct {
	t                time.Time
	rx, tx, pRx, pTx uint64
}

type mediaFlow struct {
	conn         Connection
	samples      []flowSample
	rxBps, txBps float64
	rxPps, txPps float64
	created      time.Time
	hotSince     time.Time // с какого момента идёт ровный поток
	lastHot      time.Time
	rtp          bool
	reported     bool
}

func newStreamWatch() *streamWatch {
	return &streamWatch{flows: map[string]*mediaFlow{}, muted: map[string]time.Time{}}
}

// Порты, по которым точно не звук и не видео: служебные протоколы и VPN.
// Туннель VPN похож на ровный поток UDP, но внутри него обычный трафик.
var notMediaPorts = map[string]bool{
	"53": true, "67": true, "68": true, "123": true, "137": true, "138": true, "443": true,
	"500": true, "853": true, "1194": true, "1900": true, "4500": true, "5353": true, "5355": true,
	"51820": true,
}

// Программы VPN и туннелей: их поток тоже не считаем.
var notMediaApps = []string{"vpn", "wireguard", "tailscale", "openvpn", "nordlayer", "zerotier", "mullvad", "proton", "outline", "packetpulse"}

func (s *streamWatch) add(now time.Time, conns []Connection, rtp func(c Connection) bool) []store.Event {
	seen := map[string]bool{}
	for _, c := range conns {
		if !mediaCandidate(c) {
			continue
		}
		k := strconv.Itoa(c.PID) + "|" + tupleKey(c.Proto, c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort)
		if seen[k] { // одинаковые сокеты складывает sampler, здесь берём первый
			continue
		}
		seen[k] = true
		f := s.flows[k]
		if f == nil {
			f = &mediaFlow{created: now}
			s.flows[k] = f
		}
		f.conn = c
		f.samples = append(f.samples, flowSample{now, c.BytesIn, c.BytesOut, c.PacketsIn, c.PacketsOut})
		for len(f.samples) > 2 && now.Sub(f.samples[1].t) >= streamWindow {
			f.samples = f.samples[1:]
		}
		first := f.samples[0]
		if dt := now.Sub(first.t).Seconds(); dt >= 1 {
			f.rxBps, f.txBps = rate(c.BytesIn, first.rx, dt), rate(c.BytesOut, first.tx, dt)
			f.rxPps, f.txPps = rate(c.PacketsIn, first.pRx, dt), rate(c.PacketsOut, first.pTx, dt)
		}
		if !f.rtp && rtp != nil && strings.HasPrefix(c.Proto, "udp") {
			f.rtp = rtp(c)
		}
		if f.hot() {
			if f.hotSince.IsZero() || now.Sub(f.lastHot) > streamGap {
				f.hotSince = now
			}
			f.lastHot = now
		}
	}

	var res []store.Event
	for k, f := range s.flows {
		// Соединение закрылось или давно молчит: забываем.
		if !seen[k] || now.Sub(cmp.Or(f.lastHot, f.created)) > streamForget {
			delete(s.flows, k)
			continue
		}
		if f.reported || !f.active(now) {
			continue
		}
		f.reported = true
		st := f.stream()
		app := cmp.Or(st.App, st.Process)
		if now.Before(s.muted[app]) {
			continue
		}
		s.muted[app] = now.Add(mediaQuiet)
		res = append(res, store.Event{Time: now, Kind: "stream", Title: streamTitle(st), Text: streamText(st),
			Details: &store.EventDetails{App: app, PIDs: []int{f.conn.PID}, Path: f.conn.path, Addr: stripZone(f.conn.RemoteAddr), Port: f.conn.RemotePort, From: &f.hotSince}})
	}
	for k, t := range s.muted {
		if now.After(t) {
			delete(s.muted, k)
		}
	}
	return res
}

// mediaCandidate отсеивает соединения, которые не могут быть звонком.
func mediaCandidate(c Connection) bool {
	if loopIface(c.Interface) || c.Scope == "local" {
		return false
	}
	udp := strings.HasPrefix(c.Proto, "udp")
	tcp := strings.HasPrefix(c.Proto, "tcp")
	switch {
	case udp:
		if notMediaPorts[c.RemotePort] || notMediaPorts[c.LocalPort] {
			return false
		}
	case tcp:
		// По TCP звук и видео идут в RTSP, RTMP и AirPlay, остальное это сайты.
		if !tcpMediaPorts[c.RemotePort] && !tcpMediaPorts[c.LocalPort] {
			return false
		}
	default:
		return false
	}
	name := strings.ToLower(c.App + " " + c.Process)
	for _, n := range notMediaApps {
		if strings.Contains(name, n) {
			return false
		}
	}
	return true
}

var tcpMediaPorts = map[string]bool{"554": true, "1935": true, "7000": true, "7100": true, "8554": true}

// hot: поток сейчас достаточно плотный для звука или видео.
func (f *mediaFlow) hot() bool {
	pkts := f.conn.PacketsIn+f.conn.PacketsOut > 0
	ok := func(bps, pps float64) bool {
		return bps >= streamMinBps && (!pkts || pps >= streamMinPps)
	}
	return ok(f.rxBps, f.rxPps) || ok(f.txBps, f.txPps)
}

// active: поток идёт достаточно долго и не прервался.
func (f *mediaFlow) active(now time.Time) bool {
	return !f.hotSince.IsZero() && now.Sub(f.lastHot) <= streamGap && f.lastHot.Sub(f.hotSince) >= streamAfter
}

func (s *streamWatch) list() []MediaStream { return s.listAt(time.Now()) }

func (s *streamWatch) listAt(now time.Time) []MediaStream {
	res := []MediaStream{}
	for _, f := range s.flows {
		if f.active(now) {
			res = append(res, f.stream())
		}
	}
	slices.SortFunc(res, func(a, b MediaStream) int {
		return cmp.Compare(b.RxBps+b.TxBps, a.RxBps+a.TxBps)
	})
	return res
}

// stream описывает поток: что за протокол, звонок это или трансляция, звук или видео.
func (f *mediaFlow) stream() MediaStream {
	c := f.conn
	st := MediaStream{
		App: c.App, Process: c.Process, PID: c.PID, Proto: c.Proto,
		LocalPort: c.LocalPort, RemoteAddr: c.RemoteAddr, RemotePort: c.RemotePort,
		Site: c.Site, Scope: c.Scope, Interface: c.Interface,
		RTP: f.rtp, RxBps: f.rxBps, TxBps: f.txBps, Since: f.hotSince,
	}
	if st.Site == "" {
		st.Site, _ = siteName(c.Proto, c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort)
	}
	st.Protocol, st.Kind = classifyStream(c, f.rtp)
	st.Dir = streamDir(f.rxBps, f.txBps)
	st.Media = guessMedia(f.rxBps, f.txBps, f.rxPps, f.txPps)
	return st
}

// Приложения для звонков. Сравниваем по вхождению в имя без регистра.
var callApps = []string{"zoom", "facetime", "avconferenced", "teams", "skype", "discord", "telegram",
	"whatsapp", "slack", "webex", "viber", "signal", "meet", "jitsi", "gotomeeting", "bluejeans", "element", "wire"}

var airplayApps = []string{"airplay", "airplayxpchelper", "airplayuiagent", "controlcenter", "coreaudiod", "mediaremoted"}

func hasAny(s string, list []string) bool {
	s = strings.ToLower(s)
	for _, n := range list {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func portIn(p string, lo, hi int) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= lo && n <= hi
}

// classifyStream возвращает протокол и вид потока.
func classifyStream(c Connection, rtp bool) (protocol, kind string) {
	name := c.App + " " + c.Process
	ports := []string{c.RemotePort, c.LocalPort}
	has := func(f func(p string) bool) bool { return slices.ContainsFunc(ports, f) }

	switch {
	case has(func(p string) bool { return p == "7000" || p == "7100" }) || hasAny(name, airplayApps):
		protocol, kind = "AirPlay", "airplay"
	case has(func(p string) bool { return p == "554" || p == "8554" }):
		protocol, kind = "RTSP", "broadcast"
	case has(func(p string) bool { return p == "1935" }):
		protocol, kind = "RTMP", "broadcast"
	case has(func(p string) bool { return portIn(p, 8801, 8810) }):
		protocol, kind = "Zoom", "call"
	case has(func(p string) bool { return portIn(p, 3478, 3481) || p == "5349" || portIn(p, 19302, 19309) }):
		protocol, kind = "STUN/TURN (WebRTC)", "call"
	case rtp:
		protocol, kind = "RTP", "stream"
	case has(func(p string) bool { return p == "5004" || p == "5005" }):
		protocol, kind = "RTP", "stream"
	default:
		protocol, kind = strings.ToUpper(strings.TrimRight(c.Proto, "46")), "stream"
	}
	if rtp && protocol != "RTP" {
		protocol += " · RTP"
	}
	if kind == "stream" && hasAny(name, callApps) {
		kind = "call"
	}
	return protocol, kind
}

func streamDir(rx, tx float64) string {
	switch {
	case rx >= streamMinBps && tx >= streamMinBps:
		return "both"
	case tx >= streamMinBps:
		return "send"
	}
	return "recv"
}

// guessMedia: голос это 20–60 пакетов в секунду по 60–300 байт (до 150 кбит/с),
// видео это сотни килобит и крупные пакеты.
func guessMedia(rx, tx, rxPps, txPps float64) string {
	bps, pps := max(rx, tx), rxPps
	if tx > rx {
		pps = txPps
	}
	if pps > 0 {
		if bps/pps < 400 && bps < 25000 {
			return "audio"
		}
		return "video"
	}
	if bps < 25000 {
		return "audio"
	}
	return "video"
}

var kindTitle = map[string]string{
	"call": "Идёт звонок", "airplay": "Поток AirPlay", "broadcast": "Идёт трансляция", "stream": "Аудио/видеопоток",
}

func streamTitle(s MediaStream) string {
	return kindTitle[s.Kind]
}

func streamText(s MediaStream) string {
	media := map[string]string{"audio": "звук", "video": "видео"}[s.Media]
	dir := map[string]string{"both": "отправка и приём", "send": "отправка", "recv": "приём"}[s.Dir]
	peer := cmp.Or(s.Site, s.RemoteAddr)
	text := fmt.Sprintf("%s · %s, %s · %s", cmp.Or(s.App, s.Process), media, dir, s.Protocol)
	if peer != "" && peer != "*" {
		text += " · " + peer
	}
	return text
}

// ---------- RTP по заголовкам ----------

// looksRTP проверяет заголовок RTP/RTCP (RFC 3550): версия 2 в старших битах,
// известный тип полезной нагрузки. STUN (00), QUIC (01 и 11) и DTLS (20–63)
// так не начинаются. Возвращает SSRC, чтобы сверять пакеты одного потока.
func looksRTP(b []byte) (ssrc uint32, ok bool) {
	if len(b) < 12 || b[0]>>6 != 2 {
		return 0, false
	}
	pt := b[1] & 0x7f
	switch {
	case b[1] >= 200 && b[1] <= 206: // RTCP: SSRC отправителя сразу после длины
		return uint32(b[4])<<24 | uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7]), true
	case pt <= 34 || pt >= 96:
		return uint32(b[8])<<24 | uint32(b[9])<<16 | uint32(b[10])<<8 | uint32(b[11]), true
	}
	return 0, false
}

// rtpMark считает подряд идущие пакеты RTP с одним SSRC на локальном порту.
type rtpMark struct {
	ssrc  uint32
	count int
	last  time.Time
}

const rtpNeed = 20 // столько пакетов одного потока подряд, чтобы поверить

// rtpTracker помнит, на каких локальных портах UDP идёт RTP. Ключ это порт, а не
// пара адресов: WebRTC шлёт с одного сокета разным адресатам.
type rtpTracker struct {
	mu    sync.Mutex
	ports map[uint16]*rtpMark
}

func (r *rtpTracker) see(port uint16, payload []byte, now time.Time) {
	ssrc, ok := looksRTP(payload)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ports == nil || len(r.ports) > 512 {
		r.ports = map[uint16]*rtpMark{}
	}
	m := r.ports[port]
	if !ok {
		if m != nil && m.count < rtpNeed {
			m.count = 0
		}
		return
	}
	if m == nil {
		m = &rtpMark{ssrc: ssrc}
		r.ports[port] = m
	}
	// Звонок это два потока (свой и собеседника) и RTCP: SSRC меняется,
	// поэтому считаем пакеты RTP подряд, а не только с одним SSRC.
	m.ssrc, m.last = ssrc, now
	m.count++
}

func (r *rtpTracker) is(port string, now time.Time) bool {
	p, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.ports[uint16(p)]
	return m != nil && m.count >= rtpNeed && now.Sub(m.last) < 10*time.Second
}

var rtpSeen rtpTracker

// rtpFlow: захват пакетов видел RTP на локальном порту этого соединения.
func rtpFlow(c Connection) bool {
	return captureEnabled() && rtpSeen.is(c.LocalPort, time.Now())
}
