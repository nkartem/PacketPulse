package collector

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// Что устройство рассказывает о себе: модель, прошивка, версии программ. Без
// этого сверять с базой уязвимостей нечего. Спрашиваем только то, что оно и так
// отдаёт любому соседу по сети: описание телевизора Samsung, сведения AirPlay и
// описание UPnP. Серийный номер и имя сети там тоже бывают, их не берём.

// DeviceAbout это ответы устройства о самом себе.
type DeviceAbout struct {
	Brand        string    `json:"brand,omitempty"`
	Model        string    `json:"model,omitempty"`
	OS           string    `json:"os,omitempty"`
	Type         string    `json:"type,omitempty"` // tv
	Firmware     string    `json:"firmware,omitempty"`
	FirmwareDate string    `json:"firmwareDate,omitempty"`
	Products     []Product `json:"products,omitempty"`
	Sources      []string  `json:"sources"` // кто ответил: «AirPlay», «UPnP»…
}

const (
	samsungPort = 8001
	airplayPort = 7000
)

// askAbout опрашивает устройство. nil: оно ничего не рассказало.
func askAbout(ctx context.Context, ip string, ports []OpenPort) *DeviceAbout {
	a := &DeviceAbout{Sources: []string{}}
	get := func(port int, path string) []byte {
		return getLocal(ctx, fmt.Sprintf("http://%s%s", net.JoinHostPort(ip, fmt.Sprint(port)), path))
	}
	if a.addSamsung(get(samsungPort, "/api/v2/")) {
		a.Sources = append(a.Sources, "Samsung TV")
	}
	if a.addAirPlay(get(airplayPort, "/info")) {
		a.Sources = append(a.Sources, "AirPlay")
	}
	if a.Model == "" {
		for _, loc := range upnpLocations(ctx, ip, ports) {
			if _, model, _ := upnpDescribe(ctx, ip, loc); model != "" {
				a.Model = cleanBanner(model)
				a.Sources = append(a.Sources, "UPnP")
				break
			}
		}
	}
	if len(a.Sources) == 0 {
		return nil
	}
	return a
}

// getLocal читает ответ соседа. По переходам не идёт, как и askWeb.
func getLocal(ctx context.Context, addr string) []byte {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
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
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return b
}

var reLocation = regexp.MustCompile(`(?im)^location:[ \t]*(\S+)`)

// upnpLocations: где лежит описание UPnP. Адрес называет само устройство, а
// телевизоры Samsung держат его на известном месте, даже если на запрос молчат.
func upnpLocations(ctx context.Context, ip string, ports []OpenPort) []string {
	var res []string
	for _, p := range ports {
		switch {
		case p.Proto == "udp" && p.Port == 1900:
			for _, s := range udpServices {
				if s.port != 1900 {
					continue
				}
				if _, reply := askUDP(ctx, ip, s); reply != nil {
					if m := reLocation.FindSubmatch(reply); m != nil {
						res = append(res, string(m[1]))
					}
				}
			}
		case p.Proto == "" && p.Port == 9197:
			res = append(res, fmt.Sprintf("http://%s/dmr", netip.AddrPortFrom(netip.MustParseAddr(ip), 9197)))
		}
	}
	return res
}

// addSamsung разбирает описание телевизора Samsung (Tizen, с 2016 года).
func (a *DeviceAbout) addSamsung(b []byte) bool {
	var v struct {
		Device struct{ Type, ModelName, OS, FirmwareVersion string }
	}
	if json.Unmarshal(b, &v) != nil || !strings.HasPrefix(v.Device.Type, "Samsung") {
		return false
	}
	a.Brand, a.Type = "Samsung", "tv"
	a.Model, a.OS = cleanBanner(v.Device.ModelName), cleanBanner(v.Device.OS)
	if f := cleanBanner(v.Device.FirmwareVersion); f != "Unknown" {
		a.Firmware = f
	}
	return true
}

var reAirPlaySDK = regexp.MustCompile(`^AirPlay;((\d+)(?:\.\d+)+)$`)

// addAirPlay разбирает сведения приёмника AirPlay. Чужие телевизоры и колонки
// собраны на Apple AirPlay SDK, и его версию можно найти в базе уязвимостей.
func (a *DeviceAbout) addAirPlay(b []byte) bool {
	v := parseBplist(b)
	if len(v) == 0 {
		return false
	}
	a.Brand = cmp.Or(a.Brand, cleanBanner(v["manufacturer"]))
	a.Model = cmp.Or(a.Model, cleanBanner(v["model"]))
	a.OS = cmp.Or(a.OS, cleanBanner(v["operatingSystem"]))
	if a.Firmware == "" {
		a.Firmware, a.FirmwareDate = cleanBanner(v["firmwareRevision"]), cleanBanner(v["firmwareBuildDate"])
	}
	if m := reAirPlaySDK.FindStringSubmatch(v["sdk"]); m != nil {
		// У SDK для звука версии 2.x, у SDK для видео 3.x.
		kind := "audio"
		if m[2] != "1" && m[2] != "2" {
			kind = "video"
		}
		a.Products = append(a.Products, Product{Name: "AirPlay " + kind + " SDK", Version: m[1],
			CPE: "cpe:2.3:a:apple:airplay_" + kind + "_software_development_kit:" + m[1] + ":*:*:*:*:*:*:*"})
	}
	return true
}

// parseBplist читает строки верхнего словаря двоичного plist. Остальное
// пропускает. Данные прислал сосед по сети, поэтому проверяем каждую границу.
func parseBplist(b []byte) map[string]string {
	if len(b) < 40 || string(b[:8]) != "bplist00" {
		return nil
	}
	tr := b[len(b)-32:]
	offSize, refSize := int(tr[6]), int(tr[7])
	count, top, table := binary.BigEndian.Uint64(tr[8:]), binary.BigEndian.Uint64(tr[16:]), binary.BigEndian.Uint64(tr[24:])
	size := uint64(len(b))
	if offSize < 1 || offSize > 8 || refSize < 1 || refSize > 8 || count > size || table > size {
		return nil
	}
	num := func(at uint64, n int) (uint64, bool) {
		if at > size || uint64(n) > size-at {
			return 0, false
		}
		var v uint64
		for _, c := range b[at : at+uint64(n)] {
			v = v<<8 | uint64(c)
		}
		return v, true
	}
	// object возвращает вид объекта, число элементов и где они начинаются.
	object := func(i uint64) (kind byte, n, at uint64, ok bool) {
		if i >= count {
			return
		}
		at, ok = num(table+i*uint64(offSize), offSize)
		if !ok || at >= size {
			return 0, 0, 0, false
		}
		kind, n = b[at]>>4, uint64(b[at]&15)
		at++
		if n == 15 && kind >= 4 { // длинный объект: дальше идёт число
			mark, ok := num(at, 1)
			if !ok || mark>>4 != 1 || mark&15 > 3 {
				return 0, 0, 0, false
			}
			w := 1 << (mark & 15)
			if n, ok = num(at+1, w); !ok {
				return 0, 0, 0, false
			}
			at += 1 + uint64(w)
		}
		return kind, n, at, n <= size
	}
	text := func(i uint64) (string, bool) {
		kind, n, at, ok := object(i)
		if !ok {
			return "", false
		}
		switch kind {
		case 5: // ASCII
			if at+n <= size {
				return string(b[at : at+n]), true
			}
		case 6: // UTF-16
			if at+2*n <= size {
				u := make([]uint16, n)
				for j := range u {
					u[j] = binary.BigEndian.Uint16(b[at+2*uint64(j):])
				}
				return string(utf16.Decode(u)), true
			}
		}
		return "", false
	}
	kind, n, at, ok := object(top)
	if !ok || kind != 13 {
		return nil
	}
	res := map[string]string{}
	for j := range n {
		k, ok1 := num(at+j*uint64(refSize), refSize)
		v, ok2 := num(at+(n+j)*uint64(refSize), refSize)
		if !ok1 || !ok2 {
			return nil
		}
		if key, ok := text(k); ok {
			if val, ok := text(v); ok {
				res[key] = val
			}
		}
	}
	return res
}

// applyAbout дополняет паспорт: слова самого устройства точнее догадок по портам.
func applyAbout(d *Device, a *DeviceAbout) {
	if a == nil {
		return
	}
	if d.FP == nil {
		d.FP = &Fingerprint{}
	}
	fp := d.FP
	fp.Model, fp.OS = cmp.Or(a.Model, fp.Model), cmp.Or(a.OS, fp.OS)
	if a.Type != "" {
		fp.Type, fp.TypeLabel, fp.Confidence = a.Type, typeLabels[a.Type], "точно"
		fp.Why = []string{"устройство само назвало тип и модель"}
	}
}

// ---------- по каким словам искать в базе ----------

var (
	reBrand = regexp.MustCompile(`(?i)\b(samsung|lg|sony|philips|tcl|hisense|xiaomi|panasonic|tp-link|asus|netgear|d-link|keenetic|canon|epson|brother|hp)\b`)
	// QE55Q60BAUXXC: после Q60B идут ревизия и страна, в базе их не пишут.
	reSamsungTV = regexp.MustCompile(`^((?:QE|QN|UE|UN|GQ|GU|KE|KS|UA|QA)\d{2}[A-Z]+(?:\d{4}|\d{2,3}[A-Z]?))[A-Z0-9]*$`)
	// T-NKLBDEUC-1720.7: до последнего дефиса код платформы, дальше версия.
	reSamsungFW = regexp.MustCompile(`^(T-[A-Z0-9]{6,12})-[\d.]+$`)
)

// modelQueries возвращает написания модели для поиска: как есть и покороче.
func modelQueries(model string) []string {
	model = strings.TrimSpace(model)
	if loc := reBrand.FindStringIndex(model); loc != nil && loc[0] == 0 {
		if rest := strings.TrimSpace(model[loc[1]:]); searchableModel(rest) {
			model = rest
		}
	}
	if !searchableModel(model) {
		return nil
	}
	res := []string{model}
	if m := reSamsungTV.FindStringSubmatch(strings.ToUpper(model)); m != nil && m[1] != strings.ToUpper(model) {
		res = append(res, m[1])
	}
	return res
}

// brandOf находит марку в названии производителя.
func brandOf(texts ...string) string {
	for _, t := range texts {
		if b := reBrand.FindString(t); b != "" {
			if strings.EqualFold(b, "samsung") {
				return "Samsung"
			}
			return b
		}
	}
	return ""
}
