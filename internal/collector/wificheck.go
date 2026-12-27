package collector

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Оценка своей сети Wi-Fi и поиск сети-двойника: чужой точки, которая назвалась
// именем вашей сети, чтобы к ней подключились. Агент только слушает эфир, сам
// ни к чему не подключается и ничего не отправляет.

const (
	wifiLearn    = 10 * time.Minute // в новой сети сначала запоминаем её точки
	wifiEvery    = 5 * time.Minute
	wifiQuiet    = 24 * time.Hour
	wifiMaxKnown = 100 // точек одного имени в памяти
	wifiPerHour  = 5   // уведомлений каждого вида в час, дальше одно общее
	wifiCrowd    = 5   // чужих сетей на том же канале
)

// WiFiItem это один пункт оценки. Level: ok, info, warn или bad.
type WiFiItem struct {
	Level   string `json:"level"`
	Title   string `json:"title"`
	Text    string `json:"text"`
	Cost    int    `json:"cost,omitempty"`    // сколько баллов из 100 снимает
	Unknown bool   `json:"unknown,omitempty"` // проверить не удалось
}

// Баллы. Одного warn хватает, чтобы риск стал средним (меньше 85 из 100),
// а bad всегда даёт высокий риск и снимает больше 40. Границы и сумма считаются на
// странице, в web/wifi-report.js: там к ним добавляется пароль, а он агенту не нужен.
const (
	costOpen, costWEP, costWPA = 70, 65, 60
	costOWE, costMixed         = 25, 20
	costWPS, costTKIP          = 20, 16
	costWPA2, costMinor        = 5, 5
)

// WiFiTwin это точка, похожая на двойника вашей сети.
type WiFiTwin struct {
	SSID      string `json:"ssid"`
	BSSID     string `json:"bssid"`
	Channel   string `json:"channel"`
	Band      string `json:"band"`
	Security  string `json:"security"`
	RSSI      *int   `json:"rssi,omitempty"`
	Level     string `json:"level"`
	Reason    string `json:"reason"`
	Connected bool   `json:"connected,omitempty"` // Mac подключён именно к ней
	CanTrust  bool   `json:"canTrust,omitempty"`
}

// WiFiCheck это ответ для блока «Безопасность сети».
type WiFiCheck struct {
	Items    []WiFiItem `json:"items"`
	Twins    []WiFiTwin `json:"twins"`
	NoNames  bool       `json:"noNames,omitempty"`  // имена скрыты, двойника не найти
	Learning bool       `json:"learning,omitempty"` // сеть новая, запоминаем точки
	Points   int        `json:"points"`             // сколько точек этой сети видно
	Rated    bool       `json:"rated"`              // шифрование известно, оценку считать можно
	Password bool       `json:"password,omitempty"` // у сети общий пароль: его стойкость тоже важна
}

// ---------- что точка сообщает о себе ----------

// wifiIE: сведения из маяка точки (information elements).
type wifiIE struct {
	RSN, WPA, TKIP  bool
	PMFCan, PMFMust bool // защита служебных кадров 802.11w
	WPS, WPSLocked  bool
}

func parseWiFiIE(b []byte) (r wifiIE) {
	for len(b) >= 2 {
		id, n := b[0], int(b[1])
		if b = b[2:]; n > len(b) {
			break
		}
		body := b[:n]
		b = b[n:]
		switch {
		case id == 48:
			r.RSN = true
			r.suites(body, "\x00\x0f\xac")
		case id == 221 && strings.HasPrefix(string(body), "\x00\x50\xf2\x01"):
			r.WPA = true
			r.suites(body[4:], "\x00\x50\xf2")
		case id == 221 && strings.HasPrefix(string(body), "\x00\x50\xf2\x04"):
			r.WPS = true
			for a := body[4:]; len(a) >= 4; {
				typ, l := binary.BigEndian.Uint16(a), int(binary.BigEndian.Uint16(a[2:]))
				if a = a[4:]; l > len(a) {
					break
				}
				if typ == 0x1057 && l == 1 && a[0] == 1 {
					r.WPSLocked = true
				}
				a = a[l:]
			}
		}
	}
	return r
}

// suites разбирает список шифров. Его устройство у RSN и старого WPA общее.
func (r *wifiIE) suites(b []byte, oui string) {
	tkip := func(s []byte) { r.TKIP = r.TKIP || string(s) == oui+"\x02" }
	if len(b) < 6 {
		return
	}
	tkip(b[2:6])
	b = b[6:]
	for list := range 2 { // шифры, затем способы входа
		if len(b) < 2 {
			return
		}
		n := int(binary.LittleEndian.Uint16(b))
		if b = b[2:]; n*4 > len(b) {
			return
		}
		for i := range n {
			if list == 0 {
				tkip(b[i*4 : i*4+4])
			}
		}
		b = b[n*4:]
	}
	if len(b) >= 2 && oui == "\x00\x0f\xac" {
		r.PMFMust, r.PMFCan = b[0]&0x40 != 0, b[0]&0x80 != 0
	}
}

// ---------- защита ----------

// Чем больше, тем лучше. 0: узнать не удалось.
const (
	secUnknown = iota
	secOpen
	secWEP
	secOWE
	secWPA
	secMixed
	secWPA2
	secWPA3
)

func wifiSecurity(s string) (rank int, enterprise bool) {
	s = strings.ToLower(s)
	has := func(sub string) bool { return strings.Contains(s, sub) }
	enterprise = has("enterprise") || has("eap")
	old := strings.NewReplacer("wpa2", "", "wpa3", "").Replace(s)
	switch {
	case has("wep"):
		return secWEP, false
	case has("owe") || has("enhanced"):
		return secOWE, false
	case has("wpa2") && (has("mixed") || strings.Contains(old, "wpa")):
		return secMixed, enterprise
	case has("wpa2") || has("transition"): // WPA2/WPA3 принимает и WPA2
		return secWPA2, enterprise
	case has("wpa3") || has("sae"):
		return secWPA3, enterprise
	case has("wpa"):
		return secWPA, enterprise
	case has("open") || has("none") || has("открыт"):
		return secOpen, false
	}
	return secUnknown, enterprise
}

// wifiWeaker: у точки защита хуже, чем привыкли видеть у этой сети. Разница
// между WPA2 и WPA3 не в счёт: в одной сети бывают старые и новые точки.
func wifiWeaker(point, usual string) bool {
	p, pe := wifiSecurity(point)
	u, ue := wifiSecurity(usual)
	if p == secUnknown || u == secUnknown {
		return false
	}
	return p < min(u, secWPA2) || ue && !pe
}

// wifiKin: точки одного роутера. Он раздаёт сети на соседних адресах: меняются
// первый и последний байт.
func wifiKin(a, b string) bool {
	x, err1 := net.ParseMAC(a)
	y, err2 := net.ParseMAC(b)
	return err1 == nil && err2 == nil && len(x) == 6 && len(y) == 6 && string(x[1:5]) == string(y[1:5])
}

var reFactorySSID = regexp.MustCompile(`(?i)^(tp-link|asus|netgear|d-?link|dlink|tenda|linksys|keenetic|huawei|zte|zyxel|fritz!box|xiaomi|redmi|mikrotik|ubnt|orange|livebox|vodafone|upc|sagemcom|totolink|mercusys|default)([-_ ]|\d|$)`)

// wifiAssess оценивает сеть, к которой подключён Mac.
func wifiAssess(info *WiFiInfo, own *WiFiNetwork) *WiFiCheck {
	res := []WiFiItem{}
	add := func(level string, cost int, title, text string) {
		res = append(res, WiFiItem{Level: level, Title: title, Text: text, Cost: cost})
	}
	unknown := func(title, text string) {
		res = append(res, WiFiItem{Level: "info", Title: title, Text: text, Unknown: true})
	}
	sec := info.Security
	var ie wifiIE
	if own != nil {
		sec = cmp.Or(own.Security, sec)
		ie = parseWiFiIE(own.ie)
	}
	rank, enterprise := wifiSecurity(sec)
	if ie.RSN && ie.WPA && rank == secWPA2 {
		rank = secMixed
	}
	const enc = "Шифрование"
	switch rank {
	case secOpen:
		add("bad", costOpen, enc, "Сеть открытая: всё, что не зашифровал сам сайт, видят соседи. Дома включите в роутере WPA2 или WPA3 с паролем.")
	case secWEP:
		add("bad", costWEP, enc, "WEP взламывают за минуты. Включите в роутере WPA2 или WPA3.")
	case secWPA:
		add("bad", costWPA, enc, "Первая версия WPA устарела и взламывается. Включите в роутере WPA2 или WPA3.")
	case secMixed:
		add("warn", costMixed, enc, "Роутер принимает и старый WPA вместе с WPA2. Оставьте только WPA2 или WPA3.")
	case secOWE:
		add("info", costOWE, enc, "Передача зашифрована, но пароля нет: подключиться может любой.")
	case secWPA2:
		add("ok", costWPA2, enc, "WPA2 надёжен, если пароль длинный: записанный вход подбирают без доступа к сети. Возьмите от 14 знаков. Если роутер умеет WPA3, включите его.")
	case secWPA3:
		add("ok", 0, enc, "WPA3: лучшая защита. Пароль нельзя подбирать по записанному входу.")
	default:
		unknown(enc, "Не удалось узнать, как защищена сеть.")
	}
	if own != nil && len(own.ie) > 0 {
		if ie.TKIP && rank >= secMixed {
			add("warn", costTKIP, "Старый шифр TKIP", "Роутер разрешает TKIP: он медленный и ненадёжный. Выберите в настройках только AES (CCMP).")
		}
		switch {
		case ie.WPS && ie.WPSLocked:
			add("info", costMinor, "WPS", "WPS включён, но вход по PIN сейчас заблокирован. Если не пользуетесь, выключите WPS совсем.")
		case ie.WPS:
			add("warn", costWPS, "WPS", "WPS включён. Если роутер принимает PIN из 8 цифр, его можно подобрать и узнать пароль сети. Выключите WPS в настройках роутера.")
		default:
			add("ok", 0, "WPS", "WPS выключен или роутер о нём не сообщает.")
		}
		if ie.RSN {
			switch {
			case ie.PMFMust:
				add("ok", 0, "Защита от отключения", "Включена и обязательна: чужой не отключит ваши устройства поддельной командой.")
			case ie.PMFCan:
				add("ok", 0, "Защита от отключения", "Включена для устройств, которые её умеют.")
			default:
				add("info", costMinor, "Защита от отключения", "Выключена (802.11w, PMF): устройства можно отключать от сети поддельными командами. Если в роутере есть такая настройка, включите её.")
			}
		}
	}
	if own == nil || len(own.ie) == 0 {
		const title = "WPS и защита от отключения"
		switch {
		case info.Helper != "running":
			unknown(title, "Эти сведения передаёт помощник PacketPulse Wi-Fi: запустите его командой make wifi-helper.")
		case own != nil:
			unknown(title, "Помощник PacketPulse Wi-Fi старой версии и не передаёт эти сведения. Обновите его командой make wifi-helper.")
		default:
			unknown(title, "Ваша точка не попала в последний список сетей. Обычно это проходит само за минуту.")
		}
	}
	if reFactorySSID.MatchString(info.SSID) {
		add("info", costMinor, "Имя сети", "Похоже на заводское и выдаёт марку роутера. Смените имя, а заодно и заводской пароль.")
	}
	n := 0
	for _, o := range info.Nearby {
		if o.Channel == info.Channel && o.Band == info.Band && o.BSSID != info.BSSID && (o.SSID != info.SSID || hiddenSSID(o.SSID)) {
			n++
		}
	}
	if info.Channel != "" && n >= wifiCrowd {
		add("info", 0, "Канал", fmt.Sprintf("На вашем канале чужих сетей: %d. На скорость это влияет, на безопасность нет. Можно выбрать другой канал.", n))
	}
	password := rank != secUnknown && rank != secOpen && rank != secOWE && !enterprise
	return &WiFiCheck{Items: res, Twins: []WiFiTwin{}, Rated: rank != secUnknown, Password: password}
}

func hiddenSSID(s string) bool { return s == "" || s == "<redacted>" }

// ---------- двойники ----------

type wifiKey struct{ ssid, bssid string }

// wifiGuard помнит точки сетей, к которым подключался Mac.
type wifiGuard struct {
	mu     sync.Mutex
	st     *store.Store
	emit   func(store.Event)
	known  map[wifiKey]store.WiFiPoint
	muted  map[string]time.Time
	sent   map[string][]time.Time // вид уведомления -> когда отправляли за последний час
	double map[string]time.Time   // BSSID на двух каналах: когда заметили
}

const (
	reasonWeak    = "Защита слабее, чем у вашей сети. Так выглядит поддельная сеть: к ней подключаются по знакомому имени."
	reasonNew     = "Раньше этой точки не было. Это может быть новый роутер или усилитель, а может и подделка. Если точка ваша, отметьте это."
	reasonKin     = "Раньше этой точки не было. Адрес почти как у вашего роутера, скорее всего это он и есть, но адрес можно подделать. Если точка ваша, отметьте это."
	reasonUnknown = "Не удалось узнать защиту этой точки, поэтому сравнить её с вашей сетью нельзя."
	reasonClone   = "Один и тот же адрес точки виден на двух каналах сразу: возможно, его скопировали."
)

// usual возвращает лучшую защиту проверенных точек и с какого времени знаем сеть.
func (g *wifiGuard) usual(ssid string) (security string, since time.Time, n int) {
	best := secUnknown
	for k, p := range g.known {
		if k.ssid != ssid {
			continue
		}
		n++
		if since.IsZero() || p.First.Before(since) {
			since = p.First
		}
		if r, ent := wifiSecurity(p.Security); p.Trusted {
			if ent {
				r += secWPA3
			}
			if r > best {
				best, security = r, p.Security
			}
		}
	}
	return security, since, n
}

func (g *wifiGuard) save(p store.WiFiPoint) {
	g.known[wifiKey{p.SSID, p.BSSID}] = p
	if g.st != nil {
		logErr("точки Wi-Fi", g.st.SaveWiFiPoint(p))
	}
}

// observe оценивает сеть и ищет двойников среди точек с тем же именем.
func (g *wifiGuard) observe(now time.Time, info *WiFiInfo) {
	if !info.Supported || !info.Connected {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var own *WiFiNetwork
	for i := range info.Nearby {
		if n := &info.Nearby[i]; n.BSSID != "" && strings.EqualFold(n.BSSID, info.BSSID) && n.SSID == info.SSID && n.Channel == info.Channel {
			own = n
		}
	}
	check := wifiAssess(info, own)
	info.Check = check
	if hiddenSSID(info.SSID) || info.BSSID == "" || info.BSSID == "<redacted>" {
		check.NoNames = true
		return
	}
	if g.known == nil {
		g.known = map[wifiKey]store.WiFiPoint{}
	}

	points := []WiFiNetwork{}
	for _, n := range info.Nearby {
		if n.SSID == info.SSID && n.BSSID != "" {
			n.BSSID = strings.ToLower(n.BSSID)
			points = append(points, n)
		}
	}
	mine := strings.ToLower(info.BSSID)
	if !slices.ContainsFunc(points, func(n WiFiNetwork) bool { return n.BSSID == mine }) {
		points = append(points, WiFiNetwork{SSID: info.SSID, BSSID: mine, Channel: info.Channel, Band: info.Band, Security: info.Security, RSSI: info.RSSI})
	}
	usual, since, count := g.usual(info.SSID)
	if count == 0 { // сеть новая: точку, к которой подключились, считаем образцом
		i := slices.IndexFunc(points, func(n WiFiNetwork) bool { return n.BSSID == mine })
		usual, since, count = points[i].Security, now, 1
		g.save(store.WiFiPoint{SSID: info.SSID, BSSID: mine, Security: usual, First: now, Trusted: true})
	}
	check.Learning = now.Sub(since) < wifiLearn

	if r, _ := wifiSecurity(usual); r == secUnknown {
		usual = info.Security
	}
	usualRank, _ := wifiSecurity(usual)

	channels := map[string]map[string]bool{}
	done := map[string]bool{}
	var fresh []WiFiTwin
	for _, n := range points {
		if channels[n.BSSID] == nil {
			channels[n.BSSID] = map[string]bool{}
			check.Points++
		}
		channels[n.BSSID][n.Band+n.Channel] = true
		// Защита входит в ключ: открытая копия на том же канале не должна
		// спрятаться за настоящей точкой.
		if key := n.BSSID + n.Band + n.Channel + n.Security; done[key] {
			continue
		} else {
			done[key] = true
		}
		t := WiFiTwin{SSID: n.SSID, BSSID: n.BSSID, Channel: n.Channel, Band: n.Band, Security: n.Security, RSSI: n.RSSI, Connected: n.BSSID == mine, CanTrust: true}
		rank, _ := wifiSecurity(n.Security)
		p, seen := g.known[wifiKey{n.SSID, n.BSSID}]
		trusted := seen && p.Trusted
		want := usual // с чем сравнивать защиту этой точки
		if r, _ := wifiSecurity(p.Security); trusted && r != secUnknown {
			want = p.Security
		}
		switch {
		case wifiWeaker(n.Security, want):
			t.Level, t.Reason = "bad", reasonWeak
			if g.quiet("weak|"+n.SSID+"|"+n.BSSID, now) {
				g.limited("weak", now, "Похоже на сеть-двойника Wi-Fi", t)
			}
		case rank == secUnknown && usualRank != secUnknown:
			t.Level, t.Reason, t.CanTrust = "info", reasonUnknown, false
		case trusted:
			if r, _ := wifiSecurity(p.Security); r == secUnknown && rank != secUnknown {
				p.Security = n.Security
				g.save(p)
			}
			continue
		case check.Learning && !seen && rank >= min(max(usualRank, secMixed), secWPA2):
			if count < wifiMaxKnown {
				count++
				g.save(store.WiFiPoint{SSID: n.SSID, BSSID: n.BSSID, Security: n.Security, First: now, Trusted: true})
			}
			continue
		default:
			t.Level, t.Reason = "warn", reasonNew
			if g.kin(n.SSID, n.BSSID) {
				t.Reason = reasonKin
			}
			if !seen {
				if g.quiet("new|"+n.SSID+"|"+n.BSSID, now) {
					fresh = append(fresh, t)
				}
				if count < wifiMaxKnown || g.forget(n.SSID) {
					count = min(count+1, wifiMaxKnown)
					g.save(store.WiFiPoint{SSID: n.SSID, BSSID: n.BSSID, Security: n.Security, First: now})
				}
			}
		}
		check.Twins = append(check.Twins, t)
	}
	if len(fresh) > 1 {
		if g.quiet("many|"+info.SSID, now) {
			g.send(now, "Новые точки с именем вашей сети Wi-Fi", fmt.Sprintf("%s · новых точек: %d", info.SSID, len(fresh)))
		}
	} else if len(fresh) == 1 {
		g.limited("new", now, "Новая точка с именем вашей сети Wi-Fi", fresh[0])
	}
	g.clones(now, info, points, channels, check)
	slices.SortStableFunc(check.Twins, func(a, b WiFiTwin) int { return cmp.Compare(a.Level, b.Level) }) // bad раньше warn
}

// clones: один адрес на двух каналах. При смене канала так бывает на миг,
// поэтому ждём, чтобы это повторилось через минуту.
func (g *wifiGuard) clones(now time.Time, info *WiFiInfo, points []WiFiNetwork, channels map[string]map[string]bool, check *WiFiCheck) {
	if g.double == nil {
		g.double = map[string]time.Time{}
	}
	for b := range g.double {
		if len(channels[b]) < 2 {
			delete(g.double, b)
		}
	}
	for b, ch := range channels {
		if len(ch) < 2 {
			continue
		}
		at, ok := g.double[b]
		if !ok {
			g.double[b] = now
			continue
		}
		if now.Sub(at) < time.Minute || slices.ContainsFunc(check.Twins, func(t WiFiTwin) bool { return t.BSSID == b && t.Level == "bad" }) {
			continue
		}
		i := slices.IndexFunc(points, func(n WiFiNetwork) bool { return n.BSSID == b })
		n := points[i]
		t := WiFiTwin{SSID: n.SSID, BSSID: b, Channel: n.Channel, Band: n.Band, Security: n.Security, RSSI: n.RSSI, Level: "warn", Reason: reasonClone, Connected: strings.EqualFold(b, info.BSSID)}
		check.Twins = append(check.Twins, t)
		if g.quiet("clone|"+b, now) {
			g.event(now, "Адрес точки Wi-Fi виден дважды", t)
		}
	}
}

// forget освобождает место: убирает самую старую непроверенную точку сети.
func (g *wifiGuard) forget(ssid string) bool {
	var old wifiKey
	var first time.Time
	for k, p := range g.known {
		if k.ssid == ssid && !p.Trusted && (old.bssid == "" || p.First.Before(first)) {
			old, first = k, p.First
		}
	}
	if old.bssid == "" {
		return false
	}
	delete(g.known, old)
	if g.st != nil {
		logErr("точки Wi-Fi", g.st.DeleteWiFiPoint(old.ssid, old.bssid))
	}
	return true
}

// limited отправляет уведомление, но не больше wifiPerHour в час каждого вида:
// поток выдуманных точек не должен завалить владельца или скрыть опасную.
func (g *wifiGuard) limited(kind string, now time.Time, title string, t WiFiTwin) {
	if g.sent == nil {
		g.sent = map[string][]time.Time{}
	}
	g.sent[kind] = slices.DeleteFunc(g.sent[kind], func(at time.Time) bool { return now.Sub(at) >= time.Hour })
	if t.Connected { // Mac уже на этой точке: сообщаем всегда
		g.event(now, title, t)
	} else if len(g.sent[kind]) < wifiPerHour {
		g.sent[kind] = append(g.sent[kind], now)
		g.event(now, title, t)
	} else if g.quiet("flood|"+kind, now) {
		g.send(now, "Много точек с именем вашей сети Wi-Fi", "Их список на вкладке «Wi-Fi». Новые уведомления об этом временно приостановлены.")
	}
}

// kin: адрес почти как у проверенной точки. Это только подсказка: адрес легко подделать.
func (g *wifiGuard) kin(ssid, bssid string) bool {
	for k, p := range g.known {
		if k.ssid == ssid && p.Trusted && wifiKin(k.bssid, bssid) {
			return true
		}
	}
	return false
}

func (g *wifiGuard) quiet(key string, now time.Time) bool {
	if g.muted == nil {
		g.muted = map[string]time.Time{}
	}
	for k, until := range g.muted {
		if !now.Before(until) {
			delete(g.muted, k)
		}
	}
	if _, ok := g.muted[key]; ok {
		return false
	}
	if len(g.muted) >= 4*wifiMaxKnown { // место кончилось: забываем самую старую запись, а не молчим
		var old string
		for k, until := range g.muted {
			if old == "" || until.Before(g.muted[old]) {
				old = k
			}
		}
		delete(g.muted, old)
	}
	g.muted[key] = now.Add(wifiQuiet)
	return true
}

func (g *wifiGuard) event(now time.Time, title string, t WiFiTwin) {
	text := fmt.Sprintf("%s · точка %s · канал %s · %s", t.SSID, t.BSSID, t.Channel, cmp.Or(t.Security, "?"))
	if t.Connected {
		text = "Mac подключён к ней · " + text
	}
	g.send(now, title, text)
}

func (g *wifiGuard) send(now time.Time, title, text string) {
	if g.emit != nil {
		g.emit(store.Event{Time: now, Kind: suspectKind, Title: title, Text: text})
	}
}

// ErrNoPoint: такой точки в последнем списке нет.
var ErrNoPoint = errors.New("такой точки Wi-Fi сейчас не видно")

// TrustWiFi запоминает, что точка своя.
func (c *Collector) TrustWiFi(ssid, bssid string) error {
	c.ex.mu.Lock()
	check := c.ex.wifi.Check
	c.ex.mu.Unlock()
	if check == nil {
		return ErrNoPoint
	}
	i := slices.IndexFunc(check.Twins, func(t WiFiTwin) bool { return t.CanTrust && t.SSID == ssid && t.BSSID == bssid })
	if i < 0 {
		return ErrNoPoint
	}
	g := &c.guard
	g.mu.Lock()
	first := time.Now()
	if p, ok := g.known[wifiKey{ssid, bssid}]; ok {
		first = p.First
	}
	g.save(store.WiFiPoint{SSID: ssid, BSSID: bssid, Security: check.Twins[i].Security, First: first, Trusted: true})
	g.mu.Unlock()
	next := *check // прежний ответ могут как раз отдавать странице
	next.Twins = slices.Delete(slices.Clone(check.Twins), i, i+1)
	c.ex.mu.Lock()
	if c.ex.wifi.Check == check {
		c.ex.wifi.Check = &next
	}
	c.ex.mu.Unlock()
	return nil
}

// initWiFi загружает известные точки и включает уведомления.
func (c *Collector) initWiFi(st *store.Store, emit func(store.Event)) {
	list, err := st.WiFiPoints()
	logErr("точки Wi-Fi", err)
	g := &c.guard
	g.mu.Lock()
	defer g.mu.Unlock()
	g.st, g.emit = st, emit
	if g.known == nil {
		g.known = map[wifiKey]store.WiFiPoint{}
	}
	for _, p := range list {
		g.known[wifiKey{p.SSID, p.BSSID}] = p
	}
}
