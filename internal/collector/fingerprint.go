package collector

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Паспорт устройства в локальной сети: что это за устройство, какая ОС,
// какие сервисы открыты, какие у него имена. Всё собирается без вмешательства
// в чужие устройства: лёгкий опрос портов и стандартные опросы сети (SSDP,
// NetBIOS). Куда уходит трафик другого устройства, так увидеть нельзя:
// для этого нужен роутер или ARP-перехват (здесь их нет).

// Service это открытый на устройстве сетевой сервис.
type Service struct {
	Port int    `json:"port"`
	Name string `json:"name"` // человеку: «Веб (HTTP)», «Общий доступ к файлам (SMB)»
}

// Fingerprint это собранный паспорт устройства.
type Fingerprint struct {
	Type       string     `json:"type"`                 // phone, computer, tv, printer, camera, speaker, nas, router, iot
	TypeLabel  string     `json:"typeLabel"`            // по-русски: «Телефон», «Принтер»…
	OS         string     `json:"os,omitempty"`         // «iOS», «Windows», «Android», «Linux»…
	Model      string     `json:"model,omitempty"`      // модель из UPnP (если отдал)
	Names      []string   `json:"names,omitempty"`      // имена из mDNS, NetBIOS, UPnP
	Services   []Service  `json:"services,omitempty"`   // открытые порты
	Confidence string     `json:"confidence,omitempty"` // «точно», «похоже», ""
	Probed     *time.Time `json:"probed,omitempty"`     // когда опрашивали
	Why        []string   `json:"why,omitempty"`        // по каким признакам определили тип/ОС

	upnpPort int

	// для пометки «камера» (camdetect.go)
	upnpServer, upnpType string
	web                  []string // Server, <title> и перенаправление главной страницы
	onvif                string   // как камера назвалась в ответе ONVIF
	onvifSeen            bool
}

// Порты, которые опрашиваем, и как назвать сервис и что он подсказывает.
type portInfo struct {
	name string // сервис человеку
	typ  string // на какой тип устройства намекает
	os   string // на какую ОС намекает
}

var probePorts = map[int]portInfo{
	22:    {"SSH (удалённый вход)", "", ""},
	53:    {"DNS", "router", ""},
	80:    {"Веб (HTTP)", "", ""},
	139:   {"Общий доступ (NetBIOS)", "computer", "Windows"},
	443:   {"Веб (HTTPS)", "", ""},
	445:   {"Общий доступ к файлам (SMB)", "computer", "Windows"},
	515:   {"Печать (LPD)", "printer", ""},
	548:   {"Файлы Apple (AFP)", "nas", "macOS"},
	554:   {"Видеопоток (RTSP)", "camera", ""},
	2020:  {"ONVIF (камеры Tapo)", "", ""},
	631:   {"Печать (IPP)", "printer", ""},
	1400:  {"Sonos", "speaker", ""},
	3389:  {"Удалённый рабочий стол (RDP)", "computer", "Windows"},
	5000:  {"UPnP / мультимедиа", "", ""},
	5009:  {"AirPort", "router", "macOS"},
	5353:  {"mDNS (Bonjour)", "", ""},
	7000:  {"AirPlay", "speaker", "Apple"},
	8008:  {"Chromecast", "tv", "Android"},
	8009:  {"Chromecast", "tv", "Android"},
	8060:  {"Roku", "tv", ""},
	8080:  {"Веб (альт.)", "", ""},
	8554:  {"Видеопоток (RTSP)", "camera", ""},
	9100:  {"Печать (RAW)", "printer", ""},
	32400: {"Plex", "nas", ""},
	34567: {"Видеорегистратор (XMeye)", "camera", ""},
	37777: {"Камера Dahua", "camera", ""},
	62078: {"Синхронизация Apple (iOS)", "phone", "iOS"},
}

var typeLabels = map[string]string{
	"phone": "Телефон или планшет", "computer": "Компьютер", "tv": "ТВ или приставка",
	"printer": "Принтер", "camera": "Камера", "speaker": "Колонка", "nas": "Сетевое хранилище",
	"router": "Роутер или точка доступа", "iot": "Умное устройство", "": "Устройство",
}

// ---------- кеш паспортов (по MAC, он не меняется в отличие от IP) ----------

type fpEntry struct {
	fp     Fingerprint
	probed time.Time
	busy   bool
}

var fpCache = struct {
	mu sync.Mutex
	m  map[string]*fpEntry
}{m: map[string]*fpEntry{}}

const fpTTL = 10 * time.Minute // чаще одного раза в 10 минут устройство не трогаем

// Fingerprints отдаёт известные паспорта (по MAC) для показа в LAN().
func fingerprintOf(mac string) *Fingerprint {
	fpCache.mu.Lock()
	defer fpCache.mu.Unlock()
	if e := fpCache.m[mac]; e != nil && !e.probed.IsZero() {
		fp := e.fp
		return &fp
	}
	return nil
}

// FingerprintLAN опрашивает устройства, у которых паспорт устарел. Запускается
// в фоне, пока открыта «Схема». За раз берёт несколько устройств, чтобы не
// нагружать сеть. Возвращает, запустился ли новый опрос.
func (c *Collector) FingerprintLAN(devices []Device) {
	now := time.Now()
	var todo []Device
	fpCache.mu.Lock()
	for mac, e := range fpCache.m {
		if !e.busy && now.Sub(e.probed) > devForget {
			delete(fpCache.m, mac) // телефоны меняют MAC, старые паспорта копились бы
		}
	}
	for _, d := range devices {
		if d.MAC == "" || d.IsSelf || !d.Online {
			continue
		}
		ip := net.ParseIP(d.IP)
		if ip == nil || !ip.IsPrivate() { // опрашиваем только свою сеть
			continue
		}
		e := fpCache.m[d.MAC]
		if e == nil {
			e = &fpEntry{}
			fpCache.m[d.MAC] = e
		}
		if e.busy || now.Sub(e.probed) < fpTTL {
			continue
		}
		e.busy = true
		todo = append(todo, d)
	}
	fpCache.mu.Unlock()
	if len(todo) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	// один общий опрос UPnP и один поиск ONVIF-камер на всю сеть, параллельно
	onvifCh := make(chan map[string]string, 1)
	go func() { onvifCh <- onvifSweep(ctx) }()
	ssdp := ssdpSweep(ctx)
	onvif := <-onvifCh

	sem := make(chan struct{}, 8) // не больше 8 устройств разом
	var wg sync.WaitGroup
	for _, d := range todo {
		wg.Add(1)
		sem <- struct{}{}
		go func(d Device) {
			defer wg.Done()
			defer func() { <-sem }()
			fp := probeOne(ctx, d, ssdp[d.IP])
			if desc, ok := onvif[d.IP]; ok {
				fp.onvif, fp.onvifSeen = desc, true
			}
			t := time.Now()
			fp.Probed = &t
			fpCache.mu.Lock()
			e := fpCache.m[d.MAC]
			e.fp, e.probed, e.busy = fp, t, false
			fpCache.mu.Unlock()
		}(d)
	}
	wg.Wait()
}

// probeOne собирает паспорт одного устройства: порты, NetBIOS и уже собранный
// по сети UPnP-ответ. Имена дополняет mDNS/обратный DNS, которые уже есть.
func probeOne(ctx context.Context, d Device, up ssdpDev) Fingerprint {
	var fp Fingerprint
	open := scanPorts(ctx, d.IP)
	for _, p := range open {
		if pi, ok := probePorts[p]; ok {
			fp.Services = append(fp.Services, Service{Port: p, Name: pi.name})
		} else {
			fp.Services = append(fp.Services, Service{Port: p, Name: fmt.Sprintf("Порт %d", p)})
		}
	}
	nb := netbiosName(ctx, d.IP)

	names := map[string]bool{}
	add := func(n string) {
		n = strings.TrimSpace(strings.TrimSuffix(n, "."))
		if n != "" && !strings.EqualFold(n, d.IP) {
			names[n] = true
		}
	}
	add(d.Name)
	add(strings.TrimSuffix(d.Hostname, ".local"))
	add(nb)
	add(up.name)
	for n := range names {
		fp.Names = append(fp.Names, n)
	}
	sort.Strings(fp.Names)
	fp.Model, fp.upnpPort = up.model, up.port
	fp.upnpServer, fp.upnpType = up.server, up.devType

	inferDevice(&fp, d, open, nb, up)
	// Что о себе говорит веб-страница: так узнаются камеры без RTSP наружу.
	// Роутеры, принтеры, компьютеры и телефоны не спрашиваем: они уже узнаны.
	if !slices.Contains([]string{"router", "printer", "computer", "phone"}, fp.Type) {
		for _, p := range []int{80, 8080} {
			if slices.Contains(open, p) {
				fp.web = webIdent(ctx, d.IP, p)
				break
			}
		}
	}
	fp.TypeLabel = typeLabels[fp.Type]
	return fp
}

// inferDevice определяет тип и ОС по собранным признакам и записывает, почему.
func inferDevice(fp *Fingerprint, d Device, open []int, netbios string, up ssdpDev) {
	openSet := map[int]bool{}
	for _, p := range open {
		openSet[p] = true
	}
	why := func(s string) { fp.Why = append(fp.Why, s) }
	setType := func(t, reason string) {
		if fp.Type == "" {
			fp.Type, fp.Confidence = t, "точно"
			why(reason)
		}
	}
	setOS := func(os, reason string) {
		if fp.OS == "" {
			fp.OS = os
			why(reason)
		}
	}

	if d.IsRouter {
		setType("router", "это шлюз в интернет")
	}
	// Явные порты-подсказки, от самых характерных к общим.
	for _, p := range []int{62078, 9100, 631, 515, 554, 8554, 37777, 34567, 8009, 8008, 8060, 1400, 7000, 32400, 548, 445, 3389} {
		if openSet[p] {
			pi := probePorts[p]
			if pi.typ != "" {
				setType(pi.typ, fmt.Sprintf("открыт порт %d (%s)", p, pi.name))
			}
			if pi.os != "" {
				setOS(pi.os, fmt.Sprintf("порт %d (%s)", p, pi.name))
			}
		}
	}
	// UPnP-ответ: в строке SERVER часто есть ОS, в типе устройства — что это.
	if up.server != "" {
		s := strings.ToLower(up.server)
		switch {
		case strings.Contains(s, "windows"):
			setOS("Windows", "UPnP-ответ назвал Windows")
		case strings.Contains(s, "android"):
			setOS("Android", "UPnP-ответ назвал Android")
		case strings.Contains(s, "darwin") || strings.Contains(s, "mac os"):
			setOS("macOS", "UPnP-ответ назвал macOS")
		case strings.Contains(s, "linux"):
			setOS("Linux", "UPnP-ответ назвал Linux")
		}
	}
	switch {
	case strings.Contains(up.devType, "MediaRenderer") || strings.Contains(up.devType, "tvdevice"):
		setType("tv", "UPnP: медиаприёмник")
	case strings.Contains(up.devType, "Printer"):
		setType("printer", "UPnP: принтер")
	case strings.Contains(up.devType, "InternetGatewayDevice"):
		setType("router", "UPnP: интернет-шлюз")
	}
	if netbios != "" {
		setOS("Windows", "ответил по NetBIOS")
		setType("computer", "ответил по NetBIOS")
	}
	// Производитель как последняя подсказка.
	v := strings.ToLower(d.Vendor)
	switch {
	case strings.Contains(v, "apple"):
		if fp.OS == "" && openSet[62078] {
			setOS("iOS", "Apple и порт синхронизации iOS")
		}
		setType("phone", "Apple-устройство")
	case strings.Contains(v, "samsung") || strings.Contains(v, "xiaomi") || strings.Contains(v, "huawei") || strings.Contains(v, "google"):
		setType("phone", "производитель телефонов")
	case strings.Contains(v, "sonos") || strings.Contains(v, "bose"):
		setType("speaker", "производитель колонок")
	case strings.Contains(v, "hikvision") || strings.Contains(v, "dahua") || strings.Contains(v, "axis"):
		setType("camera", "производитель камер")
	case strings.Contains(v, "hewlett") || strings.Contains(v, "canon") || strings.Contains(v, "epson") || strings.Contains(v, "brother"):
		setType("printer", "производитель принтеров")
	case strings.Contains(v, "tp-link") || strings.Contains(v, "asus") || strings.Contains(v, "netgear") || strings.Contains(v, "keenetic") || strings.Contains(v, "mikrotik"):
		if fp.Type == "" {
			setType("router", "сетевой производитель")
		}
	}
	if fp.Type == "" {
		if len(open) > 0 {
			fp.Type, fp.Confidence = "iot", "похоже"
			why("по открытым портам похоже на умное устройство")
		}
	}
}

// ---------- опрос TCP-портов ----------

func scanPorts(ctx context.Context, ip string) []int {
	ports := make([]int, 0, len(probePorts))
	for p := range probePorts {
		if p == 5353 { // mDNS по UDP, TCP-опрос ему не подходит
			continue
		}
		ports = append(ports, p)
	}
	sort.Ints(ports)
	var mu sync.Mutex
	var open []int
	var wg sync.WaitGroup
	sem := make(chan struct{}, 12)
	for _, p := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			d := net.Dialer{Timeout: 700 * time.Millisecond}
			c, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip, p))
			if err != nil {
				return
			}
			c.Close()
			mu.Lock()
			open = append(open, p)
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Ints(open)
	return open
}

// ---------- SSDP / UPnP: один опрос на всю сеть ----------

type ssdpDev struct {
	server, devType, name, model string
	port                         int // порт описания UPnP: у роутеров он часто случайный
}

var reHdr = regexp.MustCompile(`(?im)^([a-z\-]+):\s*(.*)$`)

func ssdpSweep(ctx context.Context) map[string]ssdpDev {
	res := map[string]ssdpDev{}
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return res
	}
	defer conn.Close()
	msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for i := 0; i < 2; i++ {
		conn.WriteTo([]byte(msg), dst)
	}
	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	conn.SetReadDeadline(deadline)
	buf := make([]byte, 2048)
	locs := map[string]string{} // ip -> LOCATION, дочитаем модель отдельно
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}
		host, _, _ := net.SplitHostPort(src.String())
		d := res[host]
		for _, m := range reHdr.FindAllStringSubmatch(string(buf[:n]), -1) {
			switch strings.ToUpper(m[1]) {
			case "SERVER":
				d.server = strings.TrimSpace(m[2])
			case "ST", "NT":
				if strings.Contains(m[2], "device:") {
					d.devType = strings.TrimSpace(m[2])
				}
			case "LOCATION":
				locs[host] = strings.TrimSpace(m[2])
			}
		}
		res[host] = d
	}
	// Дочитываем имя/модель из описания UPnP (локальный запрос, не в интернет).
	for host, loc := range locs {
		if p := upnpPort(host, loc); p > 0 {
			d := res[host]
			d.port = p
			res[host] = d
		}
		if name, model, dt := upnpDescribe(ctx, host, loc); name != "" || model != "" {
			d := res[host]
			d.name, d.model = name, model
			if d.devType == "" {
				d.devType = dt
			}
			res[host] = d
		}
	}
	return res
}

var (
	reFriendly = regexp.MustCompile(`(?is)<friendlyName>(.*?)</friendlyName>`)
	reModel    = regexp.MustCompile(`(?is)<modelName>(.*?)</modelName>`)
	reDevType  = regexp.MustCompile(`(?is)<deviceType>(.*?)</deviceType>`)
)

// upnpPort возвращает порт из LOCATION, если адрес принадлежит самому устройству.
func upnpPort(host, loc string) int {
	u, err := url.Parse(loc)
	if err != nil || u.Hostname() != host {
		return 0
	}
	p, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		return 0
	}
	return int(p)
}

// upnpDescribe дочитывает имя и модель из описания UPnP. Адрес берётся из
// заголовка LOCATION, который прислал сосед по сети, поэтому его проверяем: это
// должен быть http(s) ровно на тот же приватный IP, с которого пришёл SSDP-ответ
// (host). Так чужое устройство не заставит агента (а он бывает под root) сходить
// на произвольный адрес — ни в интернет, ни на служебные адреса вроде 169.254.
func upnpDescribe(ctx context.Context, host, loc string) (name, model, devType string) {
	u, err := url.Parse(loc)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() != host {
		return
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", loc, nil)
	if err != nil {
		return
	}
	// без переходов: LOCATION не должен увести запрос на другой адрес
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	s := string(b)
	if m := reFriendly.FindStringSubmatch(s); m != nil {
		name = strings.TrimSpace(m[1])
	}
	if m := reModel.FindStringSubmatch(s); m != nil {
		model = strings.TrimSpace(m[1])
	}
	if m := reDevType.FindStringSubmatch(s); m != nil {
		devType = strings.TrimSpace(m[1])
	}
	return
}

// ---------- NetBIOS: имя компьютера (в основном Windows) ----------

func netbiosName(ctx context.Context, ip string) string {
	d := net.Dialer{Timeout: 700 * time.Millisecond}
	conn, err := d.DialContext(ctx, "udp", ip+":137")
	if err != nil {
		return ""
	}
	defer conn.Close()
	// Запрос статуса узла (node status request) к «*».
	req := []byte{0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		0x20, 0x43, 0x4b} // 0x20 + закодированное '*' (CK AA…)
	for i := 0; i < 15; i++ {
		req = append(req, 0x41, 0x41)
	}
	req = append(req, 0, 0, 0x21, 0, 1)
	conn.SetDeadline(time.Now().Add(700 * time.Millisecond))
	if _, err := conn.Write(req); err != nil {
		return ""
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 57 {
		return ""
	}
	count := int(buf[56])
	r := bufio.NewReader(strings.NewReader(string(buf[57:n])))
	for i := 0; i < count; i++ {
		name := make([]byte, 18)
		if _, err := io.ReadFull(r, name); err != nil {
			break
		}
		flags := name[16]
		typ := name[15]
		nm := strings.TrimRight(string(name[:15]), " \x00")
		if typ == 0x20 || (typ == 0x00 && flags&0x80 == 0) { // уникальное имя рабочей станции/сервера
			if nm != "" && nm != "__MSBROWSE__" {
				return nm
			}
		}
	}
	return ""
}
