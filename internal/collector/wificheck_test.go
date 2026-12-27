package collector

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

func ie(id byte, body string) []byte { return append([]byte{id, byte(len(body))}, body...) }

const (
	rsnHead = "\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02"
	rsnTKIP = "\x01\x00\x00\x0f\xac\x02\x02\x00\x00\x0f\xac\x04\x00\x0f\xac\x02\x01\x00\x00\x0f\xac\x02"
	wpaOld  = "\x00\x50\xf2\x01\x01\x00\x00\x50\xf2\x02\x01\x00\x00\x50\xf2\x02\x01\x00\x00\x50\xf2\x02"
	wpsHead = "\x00\x50\xf2\x04\x10\x4a\x00\x01\x10"
)

func TestParseWiFiIE(t *testing.T) {
	for name, c := range map[string]struct {
		in   []byte
		want wifiIE
	}{
		"пусто":            {nil, wifiIE{}},
		"WPA2":             {ie(48, rsnHead+"\x00\x00"), wifiIE{RSN: true}},
		"PMF можно":        {ie(48, rsnHead+"\x80\x00"), wifiIE{RSN: true, PMFCan: true}},
		"PMF обязательна":  {ie(48, rsnHead+"\xc0\x00"), wifiIE{RSN: true, PMFCan: true, PMFMust: true}},
		"TKIP":             {ie(48, rsnTKIP+"\x00\x00"), wifiIE{RSN: true, TKIP: true}},
		"старый WPA":       {append(ie(48, rsnHead), ie(221, wpaOld)...), wifiIE{RSN: true, WPA: true, TKIP: true}},
		"WPS":              {ie(221, wpsHead), wifiIE{WPS: true}},
		"WPS заблокирован": {ie(221, wpsHead+"\x10\x57\x00\x01\x01"), wifiIE{WPS: true, WPSLocked: true}},
		"обрезано":         {ie(48, rsnHead)[:9], wifiIE{}},
		"лживый счётчик":   {ie(48, "\x01\x00\x00\x0f\xac\x04\xff\xff\x00\x0f\xac\x02"), wifiIE{RSN: true}},
	} {
		if got := parseWiFiIE(c.in); got != c.want {
			t.Errorf("%s: %+v, нужно %+v", name, got, c.want)
		}
	}
}

func FuzzWiFiIE(f *testing.F) {
	f.Add(ie(48, rsnHead+"\xc0\x00"))
	f.Add(append(ie(221, wpaOld), ie(221, wpsHead+"\x10\x57\x00\x01\x01")...))
	f.Fuzz(func(t *testing.T, b []byte) { parseWiFiIE(b) })
}

func TestWiFiSecurity(t *testing.T) {
	for s, want := range map[string]int{
		"": secUnknown, "Open": secOpen, "открытая": secOpen, "WEP": secWEP, "OWE": secOWE, "WPA Personal": secWPA,
		"WPA2 Personal (mixed)": secMixed, "WPA2 Personal": secWPA2, "WPA2 PSK · WPA2 Personal": secWPA2,
		"WPA2/WPA3 Personal": secWPA2, "WPA3 Transition": secWPA2, "WPA3 Personal": secWPA3, "WPA2 Enterprise": secWPA2,
	} {
		if got, _ := wifiSecurity(s); got != want {
			t.Errorf("%q: %d, нужно %d", s, got, want)
		}
	}
	for _, c := range []struct {
		point, usual string
		want         bool
	}{
		{"Open", "WPA2 Personal", true}, {"WPA2 Personal", "WPA3 Personal", false}, {"WPA2 Personal", "WPA2 Enterprise", true},
		{"", "WPA2 Personal", false}, {"Open", "Open", false}, {"WPA2 Personal (mixed)", "WPA2 Personal", true},
	} {
		if got := wifiWeaker(c.point, c.usual); got != c.want {
			t.Errorf("%q против %q: %v", c.point, c.usual, got)
		}
	}
}

// Адреса для примеров: 00:00:5e:00:53:xx отведены для документации.
const (
	homeAP  = "00:00:5e:00:53:01"
	homeAP5 = "02:00:5e:00:53:02" // второй диапазон того же роутера
	otherAP = "02:11:22:33:44:55"
)

func home(nets ...WiFiNetwork) *WiFiInfo {
	return &WiFiInfo{Supported: true, Connected: true, SSID: "Example", BSSID: homeAP, Channel: "6", Band: "2GHz", Security: "WPA2 Personal",
		Nearby: append([]WiFiNetwork{{SSID: "Example", BSSID: homeAP, Channel: "6", Band: "2GHz", Security: "WPA2 Personal"}}, nets...)}
}

func ap(bssid, ch, sec string) WiFiNetwork {
	return WiFiNetwork{SSID: "Example", BSSID: bssid, Channel: ch, Band: "2GHz", Security: sec}
}

func TestWiFiTwins(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var events []store.Event
	g := &wifiGuard{emit: func(e store.Event) { events = append(events, e) }}
	see := func(after time.Duration, nets ...WiFiNetwork) *WiFiCheck {
		now = now.Add(after)
		events = nil
		info := home(nets...)
		g.observe(now, info)
		return info.Check
	}

	if c := see(0, ap(otherAP, "1", "Open")); len(c.Twins) != 1 || c.Twins[0].Level != "bad" || len(events) != 1 || !c.Learning {
		t.Fatalf("открытая сеть с тем же именем видна сразу: %+v %v", c, events)
	}
	if c := see(time.Minute, ap("02:22:22:22:22:22", "1", "WPA2 Personal")); len(c.Twins) != 0 || len(events) != 0 || c.Points != 2 {
		t.Errorf("в новой сети точки запоминаем молча: %+v %v", c, events)
	}
	if c := see(time.Hour, ap("02:22:22:22:22:22", "1", "WPA3 Personal")); len(c.Twins) != 0 || c.Learning {
		t.Errorf("известная точка не двойник: %+v", c)
	}
	// Похожий адрес не пропуск: его легко подделать.
	for range 2 {
		c := see(time.Hour, ap(homeAP5, "36", "WPA2 Personal"))
		if len(c.Twins) != 1 || c.Twins[0].Reason != reasonKin {
			t.Errorf("похожий адрес: %+v", c)
		}
	}
	// Открытая копия на том же канале не прячется за настоящей точкой.
	if c := see(time.Hour, ap(homeAP, "6", "Open")); len(c.Twins) != 1 || c.Twins[0].Level != "bad" || len(events) != 1 {
		t.Errorf("копия на том же канале: %+v %v", c, events)
	}
	if c := see(time.Minute, ap("02:22:22:22:22:22", "1", "")); len(c.Twins) != 1 || c.Twins[0].Level != "info" || c.Twins[0].CanTrust {
		t.Errorf("защита неизвестна: %+v", c)
	}
	c := see(time.Hour, ap("02:33:33:33:33:33", "1", "WPA2 Personal"))
	if len(c.Twins) != 1 || c.Twins[0].Level != "warn" || len(events) != 1 {
		t.Errorf("новая точка: %+v %v", c, events)
	}
	if c := see(time.Minute, ap("02:33:33:33:33:33", "1", "WPA2 Personal")); len(c.Twins) != 1 || len(events) != 0 {
		t.Errorf("второй раз видно на странице, но без уведомления: %+v %v", c, events)
	}
	// Известная точка вдруг стала открытой.
	if c := see(time.Minute, ap("02:22:22:22:22:22", "1", "Open")); len(c.Twins) != 1 || c.Twins[0].Level != "bad" || len(events) != 1 {
		t.Errorf("ослабла защита: %+v %v", c, events)
	}
	// Поток выдуманных точек: одно уведомление и предел памяти.
	var many []WiFiNetwork
	for i := range 300 {
		many = append(many, ap("02:44:"+string("0123456789abcdef"[i/16%16])+string("0123456789abcdef"[i%16])+":00:"+string("0123456789abcdef"[i/256])+"0:01", "1", "WPA2 Personal"))
	}
	if see(time.Hour, many...); len(events) != 1 || len(g.known) > wifiMaxKnown {
		t.Errorf("поток точек: уведомлений %d, в памяти %d", len(events), len(g.known))
	}
	// После потока опасная точка всё равно видна, и новая тоже.
	if see(time.Hour, ap("02:66:66:66:66:66", "1", "Open")); len(events) != 1 || !strings.Contains(events[0].Title, "двойника") {
		t.Errorf("после потока: %v", events)
	}
	if see(time.Hour, ap("02:77:77:77:77:77", "1", "WPA2 Personal")); len(events) != 1 {
		t.Errorf("новая точка после потока: %v", events)
	}
	// По одной выдуманной точке за раз: предел в час и одно общее уведомление.
	total := 0
	now = now.Add(2 * time.Hour)
	for i := range 20 {
		see(time.Minute, ap("02:88:88:88:88:"+string("0123456789abcdef"[i/16])+string("0123456789abcdef"[i%16]), "1", "Open"))
		total += len(events)
	}
	if total != wifiPerHour+1 {
		t.Errorf("уведомлений %d", total)
	}
}

func TestWiFiClone(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	n := 0
	g := &wifiGuard{emit: func(store.Event) { n++ }}
	for i, want := range []int{0, 0, 1, 1} { // смена канала на миг не считается
		info := home(ap(homeAP, "11", "WPA2 Personal"))
		g.observe(now.Add(time.Duration(i)*40*time.Second), info)
		if len(info.Check.Twins) != want {
			t.Errorf("замер %d: %+v", i, info.Check.Twins)
		}
	}
	if n != 1 {
		t.Errorf("уведомлений %d", n)
	}
}

// Сеть с неизвестной защитой не делает открытую точку своей.
func TestWiFiUnknownSecurity(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	g := &wifiGuard{}
	info := home(ap(otherAP, "1", "Open"))
	info.Security, info.Nearby[0].Security = "", ""
	g.observe(now, info)
	if g.known[wifiKey{"Example", otherAP}].Trusted || len(info.Check.Twins) != 1 {
		t.Errorf("%+v", info.Check)
	}
	g.observe(now.Add(time.Minute), home())
	if s := g.known[wifiKey{"Example", homeAP}].Security; s != "WPA2 Personal" {
		t.Errorf("защита не уточнилась: %q", s)
	}
}

func TestTrustWiFi(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c := New(time.Minute)
	c.initWiFi(st, nil)
	info := home(ap(otherAP, "1", "Open"))
	c.guard.observe(time.Now(), info)
	c.ex.wifi = *info
	if c.TrustWiFi("Example", "02:99:99:99:99:99") == nil {
		t.Error("доверять можно только точке из списка")
	}
	if err := c.TrustWiFi("Example", otherAP); err != nil || len(c.ex.wifi.Check.Twins) != 0 {
		t.Fatalf("%v %+v", err, c.ex.wifi.Check)
	}
	// После перезапуска агента решение владельца сохраняется.
	c2 := New(time.Minute)
	c2.initWiFi(st, nil)
	again := home(ap(otherAP, "1", "Open"), ap("02:55:55:55:55:55", "1", "Open"))
	c2.guard.observe(time.Now(), again)
	if tw := again.Check.Twins; len(tw) != 1 || tw[0].BSSID != "02:55:55:55:55:55" {
		t.Errorf("после перезапуска: %+v", tw)
	}
}

func TestWiFiItems(t *testing.T) {
	level := func(info *WiFiInfo, title string) string {
		g := &wifiGuard{}
		g.observe(time.Now(), info)
		for _, i := range info.Check.Items {
			if i.Title == title {
				return i.Level
			}
		}
		return ""
	}
	good := home()
	good.Nearby[0].ie = append(ie(48, rsnHead+"\x80\x00"), ie(221, wpsHead)...)
	if level(good, "Шифрование") != "ok" || level(good, "WPS") != "warn" || level(good, "Защита от отключения") != "ok" {
		t.Errorf("%+v", good.Check.Items)
	}
	old := home()
	old.Helper = "running"
	if level(old, "WPS и защита от отключения") != "info" || level(old, "WPS") != "" {
		t.Errorf("старый помощник: %+v", old.Check.Items)
	}
	open := &WiFiInfo{Supported: true, Connected: true, SSID: "<redacted>", Security: "открытая"}
	if level(open, "Шифрование") != "bad" || !open.Check.NoNames {
		t.Errorf("%+v", open.Check)
	}
	named := home()
	named.SSID = "TP-Link_0000"
	if level(named, "Имя сети") != "info" || level(home(), "Имя сети") != "" {
		t.Error("заводское имя")
	}
}

// Баллы согласованы с уровнями: warn делает риск средним, bad снимает больше 40 (границы в web/wifi-report.js).
func TestWiFiCosts(t *testing.T) {
	for sec, want := range map[string]struct{ rated, password bool }{
		"Open": {true, false}, "OWE": {true, false}, "WEP": {true, true}, "WPA Personal": {true, true}, "WPA2 Personal (mixed)": {true, true},
		"WPA2 Personal": {true, true}, "WPA3 Personal": {true, true}, "WPA2 Enterprise": {true, false}, "": {false, false},
	} {
		for _, body := range []string{"", rsnHead + "\x80\x00", rsnTKIP + "\x00\x00"} {
			info := home()
			info.Security, info.Nearby[0].Security = sec, sec
			if body != "" {
				info.Nearby[0].ie = append(ie(48, body), ie(221, wpsHead)...)
			}
			c := wifiAssess(info, &info.Nearby[0])
			if c.Rated != want.rated || c.Password != want.password {
				t.Errorf("%q: %+v", sec, c)
			}
			for _, i := range c.Items {
				if i.Level == "bad" && i.Cost <= 40 || i.Level == "warn" && i.Cost <= 15 || i.Unknown && i.Cost > 0 || i.Cost < 0 || i.Cost > 100 {
					t.Errorf("%q: %+v", sec, i)
				}
			}
			if body == "" && !c.Items[len(c.Items)-1].Unknown {
				t.Errorf("%q: без сведений точки WPS не проверен: %+v", sec, c.Items)
			}
		}
	}
}

// У каждого текста оценки есть перевод.
func TestWiFiTextsTranslated(t *testing.T) {
	src, _ := os.ReadFile("wificheck.go")
	dict, _ := os.ReadFile("../../web/i18n-en.js")
	n := 0
	for _, m := range regexp.MustCompile(`"([^"\n]*[А-Яа-я][^"\n]*)"`).FindAllStringSubmatch(string(src), -1) {
		s := m[1]
		if s == "открыт" || s == "точки Wi-Fi" || strings.Contains(s, "%") || strings.HasSuffix(s, "· ") {
			continue // части правил, журнал агента и шаблоны, у них свои ключи
		}
		n++
		if !strings.Contains(string(dict), `"`+s+`":`) {
			t.Errorf("нет перевода: %s", s)
		}
	}
	if n < 20 {
		t.Errorf("нашлось всего %d текстов", n)
	}
}
