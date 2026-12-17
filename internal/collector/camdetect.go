package collector

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Пометка «возможно, камера». Камеру выдают открытые видеопорты (RTSP),
// ответ на поиск ONVIF, тип UPnP, веб-сервер с характерной подписью, имя и
// производитель по MAC. Каждая находка даёт баллы, а на странице видно, за что
// именно устройство помечено.
//
// Камеры не трогаем сверх обычного: никаких паролей, видео не открываем, RTSP
// не спрашиваем. Поиск ONVIF — один общий multicast-запрос на сеть, как SSDP, а
// веб-страницу читаем один раз (GET /) за опрос паспорта, не чаще раза в 10 минут.
// Пометка значит, что устройство умеет отдавать видео, а не что оно снимает
// прямо сейчас: по соседям этого не видно.

// CameraHint это причины считать устройство камерой.
type CameraHint struct {
	Level   string   `json:"level"`   // likely: похоже на камеру, possible: может быть камерой
	Reasons []string `json:"reasons"` // за что пометили, по-русски
}

// camSigns это всё, что известно об устройстве и может выдать камеру.
type camSigns struct {
	vendor     string   // производитель по MAC
	names      []string // имена из сети: mDNS, DHCP, UPnP, NetBIOS
	model      string
	ports      []int    // открытые TCP-порты
	upnpServer string   // строка SERVER из ответа SSDP
	upnpType   string   // тип устройства UPnP
	web        []string // что сказал веб-сервер: Server, заголовок страницы, куда перенаправил
	onvif      string   // ответ на поиск ONVIF: «» — не отвечало, иначе имя/модель из него
	onvifSeen  bool
}

// Производители, которые делают почти только камеры и регистраторы. По MAC
// таких мало: дешёвые камеры часто ставят чужой Wi-Fi-модуль.
var camVendors = []struct{ needle, brand string }{
	{"hikvision", "Hikvision"}, {"dahua", "Dahua"}, {"ezviz", "EZVIZ"}, {"uniview", "Uniview"},
	{"axis communications", "Axis"}, {"hanwha", "Hanwha (Wisenet)"}, {"vivotek", "VIVOTEK"},
	{"mobotix", "MOBOTIX"}, {"wyze", "Wyze"}, {"arlo", "Arlo"}, {"foscam", "Foscam"},
	{"reolink", "Reolink"}, {"amcrest", "Amcrest"}, {"imou", "Imou"}, {"xiongmai", "Xiongmai"},
	{"avigilon", "Avigilon"}, {"milesight", "Milesight"}, {"tiandy", "Tiandy"}, {"geovision", "GeoVision"},
}

// Признаки камеры в именах, модели и ответах устройства. Бренды, у которых
// есть не только камеры (TP-Link, Xiaomi, Eufy), сюда не входят, а у Tapo
// камерами считаются только модели серии C.
var (
	reCamBrand = regexp.MustCompile(`(?i)\b(hikvision|hikvision-webs|dnvrs-webs|app-webs|dahua|ezviz|uniview|vivotek|mobotix|wyze ?cam|reolink|amcrest|foscam|imou|xmeye|annke|swann|lorex|hanwha|wisenet|milesight|tiandy|geovision|vstarcam|sricam|dropcam|nest ?cam)\b`)
	reCamWord  = regexp.MustCompile(`(?i)(^|[^a-z])(ip ?cam(era)?|web ?cam(era)?|net ?cam(era)?|network ?camera|camera|cam|ipc|nvr|dvr|doorbell|video ?server|tapo[ _-]?c\d+)([^a-z]|$)`)
	reHikLogin = regexp.MustCompile(`(?i)/doc/page/login\.asp`) // так веб-интерфейс Hikvision перенаправляет на вход
)

// Видеопорты: что значат, сколько баллов дают.
var camPorts = []struct {
	port   int
	score  int
	reason string
}{
	{554, 3, "открыт порт 554 (RTSP, видеопоток)"},
	{8554, 3, "открыт порт 8554 (RTSP, видеопоток)"},
	{37777, 3, "открыт порт 37777 (управление камерой Dahua)"},
	{34567, 3, "открыт порт 34567 (видеорегистратор XMeye)"},
	{2020, 1, "открыт порт 2020 (ONVIF у камер TP-Link Tapo)"},
}

// cameraHint складывает баллы. Три и больше: похоже на камеру, два: может быть.
// Один слабый признак (только имя или только порт 2020) пометки не даёт.
func cameraHint(s camSigns) *CameraHint {
	score := 0
	var why []string
	add := func(n int, r string) {
		if !slices.Contains(why, r) {
			score += n
			why = append(why, r)
		}
	}
	for _, p := range camPorts {
		if slices.Contains(s.ports, p.port) {
			add(p.score, p.reason)
		}
	}
	if s.onvifSeen {
		add(3, "ответило на поиск ONVIF как видеокамера"+suffix(s.onvif))
	}
	if t := strings.ToLower(s.upnpType); strings.Contains(t, "camera") || strings.Contains(t, "networkvideo") {
		add(3, "UPnP: тип устройства — камера"+suffix(s.upnpType))
	}
	v := strings.ToLower(s.vendor)
	for _, cv := range camVendors {
		if strings.Contains(v, cv.needle) {
			add(2, "MAC-адрес производителя камер: "+cv.brand)
			break
		}
	}
	// Что устройство говорит о себе: веб-сервер и ответ UPnP.
	for _, w := range append([]string{s.upnpServer}, s.web...) {
		if w == "" {
			continue
		}
		if m := reCamBrand.FindString(w); m != "" || reHikLogin.MatchString(w) {
			add(3, "веб-интерфейс или ответ устройства похож на камеру: "+short(w))
			break
		}
		if reCamWord.MatchString(w) {
			add(2, "ответ устройства упоминает камеру: "+short(w))
			break
		}
	}
	for _, n := range append([]string{s.model}, s.names...) {
		if n == "" {
			continue
		}
		if reCamBrand.MatchString(n) || reCamWord.MatchString(n) {
			add(2, "имя или модель похожи на камеру: "+short(n))
			break
		}
	}
	switch {
	case score >= 3:
		return &CameraHint{Level: "likely", Reasons: why}
	case score == 2:
		return &CameraHint{Level: "possible", Reasons: why}
	}
	return nil
}

func suffix(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return ""
	}
	return " (" + short(s) + ")"
}

func short(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60]) + "…"
	}
	return s
}

// applyCamera помечает устройство. Тип «камера» ставится, только если тип ещё
// не известен точно; тип, заданный вручную, не трогаем, и если человек назвал
// устройство не камерой, пометку не показываем.
func applyCamera(d *Device, check *DevCheck) {
	s := camSigns{vendor: d.Vendor, names: []string{d.Name, strings.TrimSuffix(d.Hostname, ".local")}}
	if fp := d.FP; fp != nil {
		s.names = append(s.names, fp.Names...)
		s.model = fp.Model
		for _, sv := range fp.Services {
			s.ports = append(s.ports, sv.Port)
		}
		s.upnpServer, s.upnpType = fp.upnpServer, fp.upnpType
		s.web = append(s.web, fp.web...)
		s.onvif, s.onvifSeen = fp.onvif, fp.onvifSeen
	}
	if check != nil {
		if check.Ports != nil {
			for _, p := range check.Ports.Ports {
				if p.Proto == "" {
					s.ports = append(s.ports, p.Port)
				}
				s.web = append(s.web, p.Banner, p.Title)
			}
		}
		if a := check.About; a != nil {
			s.web = append(s.web, strings.TrimSpace(a.Brand+" "+a.Model))
		}
	}
	h := cameraHint(s)
	fp := d.FP
	manual := fp != nil && fp.Confidence == "вручную"
	if manual && fp.Type == "camera" {
		if h == nil {
			h = &CameraHint{Level: "likely"}
		}
		h.Reasons = append(h.Reasons, "тип «камера» задан вручную")
	}
	if h == nil || manual && fp.Type != "camera" {
		return
	}
	d.Camera = h
	if h.Level != "likely" {
		return
	}
	if fp == nil {
		fp = &Fingerprint{}
		d.FP = fp
	}
	if fp.Type == "" || fp.Type == "iot" || fp.Confidence == "похоже" {
		fp.Type, fp.TypeLabel, fp.Confidence = "camera", typeLabels["camera"], "похоже"
		fp.Why = append(fp.Why, "признаки камеры")
	}
}

// ---------- веб-страница устройства: одна строка о себе ----------

// webIdent читает с устройства главную страницу (GET /) и возвращает, что она
// говорит о себе: заголовок Server, <title> и адрес перенаправления. Только
// приватные адреса, без переходов и без паролей.
func webIdent(ctx context.Context, ip string, port int) []string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.IsPrivate() {
		return nil
	}
	return readWebIdent(ctx, "http://"+net.JoinHostPort(ip, fmt.Sprint(port))+"/")
}

func readWebIdent(ctx context.Context, u string) []string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "PacketPulse")
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var res []string
	if s := resp.Header.Get("Server"); s != "" {
		res = append(res, s)
	}
	if l := resp.Header.Get("Location"); l != "" {
		res = append(res, l)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if m := reTitle.FindSubmatch(b); m != nil {
		if t := strings.TrimSpace(string(m[1])); t != "" {
			res = append(res, t)
		}
	}
	return res
}

// ---------- поиск ONVIF (WS-Discovery): один запрос на всю сеть ----------

var (
	reScope = regexp.MustCompile(`onvif://www\.onvif\.org/(name|hardware)/([^\s<]+)`)
)

func wsdProbe() []byte {
	var id [16]byte
	rand.Read(id[:])
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
	return []byte(`<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action><a:MessageID>uuid:` + uuid + `</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header><s:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></s:Body></s:Envelope>`)
}

// onvifReply разбирает ответ на поиск: камера ли это и как она себя назвала.
func onvifReply(b []byte) (desc string, ok bool) {
	s := string(b)
	if !strings.Contains(s, "NetworkVideoTransmitter") && !strings.Contains(s, "onvif://www.onvif.org") {
		return "", false
	}
	var parts []string
	for _, m := range reScope.FindAllStringSubmatch(s, -1) {
		v, err := url.PathUnescape(m[2])
		if err != nil {
			v = m[2]
		}
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(parts, v) {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " "), true
}

// onvifSweep шлёт поиск ONVIF на multicast-адрес и собирает ответы камер (ip →
// как назвалась). Тот же запрос делает любая программа просмотра камер.
func onvifSweep(ctx context.Context) map[string]string {
	res := map[string]string{}
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return res
	}
	defer conn.Close()
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 3702}
	if _, err := conn.WriteTo(wsdProbe(), dst); err != nil {
		return res
	}
	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	conn.SetReadDeadline(deadline)
	buf := make([]byte, 8192)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}
		host, _, _ := net.SplitHostPort(src.String())
		if desc, ok := onvifReply(buf[:n]); ok {
			res[host] = desc
		}
	}
	return res
}
