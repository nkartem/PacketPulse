package collector

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestWiFiRouter(t *testing.T) {
	now := time.Now()
	d := Device{IP: "192.0.2.1", Vendor: "Example", IsRouter: true, FP: &Fingerprint{Model: "guess"}}
	scan := func(v ...Vuln) *DevCheck {
		return &DevCheck{Vulns: &VulnScan{At: now, Checked: []VulnCheck{{Name: "dnsmasq 2.80"}}, Vulns: v}}
	}
	crit := Vuln{ID: "a", Product: "dnsmasq 2.80", Severity: "critical", Score: 9.8}
	model, similar, low := crit, crit, crit
	model.ByModel, low.Severity = true, "low"
	similar.ByModel, similar.Similar = true, true
	distro := scan(crit)
	distro.Vulns.Checked[0].Distro = true
	failed, old, oldBad, nothing := scan(), scan(), scan(crit), scan()
	failed.Vulns.Error = "x"
	old.Vulns.At, oldBad.Vulns.At = now.Add(-40*24*time.Hour), now.Add(-40*24*time.Hour)
	nothing.Vulns.Checked = []VulnCheck{{Name: "TV", ByModel: true, Similar: true}}
	for name, c := range map[string]struct {
		r       *DevCheck
		level   string
		unknown bool
	}{
		"не проверяли": {nil, "info", true}, "только порты": {&DevCheck{}, "info", true}, "ошибка": {failed, "info", true},
		"нечего сверять": {nothing, "info", true}, "давно": {old, "info", true}, "чисто": {scan(), "ok", false},
		"мелочь": {scan(low), "ok", false}, "похожие": {scan(similar), "ok", false}, "по модели": {scan(model), "warn", false},
		"сборка Linux": {distro, "warn", false}, "дыра": {scan(crit), "bad", false}, "дыра давно": {oldBad, "bad", false},
	} {
		got := wifiRouter(d, c.r, now)
		i := got.Item
		if i.Level != c.level || i.Unknown != c.unknown || i.Title == "" || i.Text == "" || (i.Cost > 0) != (c.level == "bad" || c.level == "warn") {
			t.Errorf("%s: %+v", name, i)
		}
	}
	about := scan()
	about.About = &DeviceAbout{Model: "AX1", Firmware: "1.2"}
	d.CustomModel = "AX2"
	if r := wifiRouter(d, about, now); r.Model != "AX2" || !r.Manual || r.Firmware != "1.2" || len(r.Programs) != 1 {
		t.Errorf("%+v", r)
	}
	if r := wifiRouter(Device{}, nil, now); !r.Item.Unknown || r.IP != "" {
		t.Errorf("%+v", r)
	}
}

func TestWiFiRouterTranslated(t *testing.T) {
	src, _ := os.ReadFile("wifirouter.go")
	dict, _ := os.ReadFile("../../web/i18n-en.js")
	list := regexp.MustCompile(`"([^"\n]*[А-Яа-я][^"\n]*)"`).FindAllStringSubmatch(string(src), -1)
	if len(list) < 8 {
		t.Fatalf("нашлось всего %d текстов", len(list))
	}
	for _, m := range list {
		if !strings.Contains(string(dict), `"`+m[1]+`":`) {
			t.Errorf("нет перевода: %s", m[1])
		}
	}
}
