package collector

import (
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// makeBplist собирает двоичный plist из строк, чтобы не хранить чужой ответ.
func makeBplist(kv ...string) []byte {
	b := []byte("bplist00")
	var offs []int
	n := len(kv) / 2
	offs = append(offs, len(b))
	b = append(b, 0xD0|byte(n))
	for i := range n { // сначала ссылки на ключи, потом на значения
		b = append(b, byte(1+2*i))
	}
	for i := range n {
		b = append(b, byte(2+2*i))
	}
	for _, s := range kv {
		offs = append(offs, len(b))
		if len(s) < 15 {
			b = append(b, 0x50|byte(len(s)))
		} else {
			b = append(b, 0x5F, 0x10, byte(len(s)))
		}
		b = append(b, s...)
	}
	table := len(b)
	for _, o := range offs {
		b = binary.BigEndian.AppendUint16(b, uint16(o))
	}
	b = append(b, 0, 0, 0, 0, 0, 0, 2, 1)
	b = binary.BigEndian.AppendUint64(b, uint64(len(offs)))
	b = binary.BigEndian.AppendUint64(b, 0)
	return binary.BigEndian.AppendUint64(b, uint64(table))
}

func tvInfo() []byte {
	return makeBplist("sdk", "AirPlay;3.5.0.244", "manufacturer", "Samsung", "model", "QBQ60",
		"firmwareRevision", "T-NKLBDEUC-1720.7", "firmwareBuildDate", "Nov 21 2023", "operatingSystem", "Tizen")
}

func TestAboutSamsungTV(t *testing.T) {
	a := &DeviceAbout{}
	if !a.addSamsung([]byte(`{"device":{"type":"Samsung SmartTV","modelName":"QE55Q60BAUXXC","OS":"Tizen","firmwareVersion":"Unknown"}}`)) || !a.addAirPlay(tvInfo()) {
		t.Fatal("ответ не разобран")
	}
	if a.Model != "QE55Q60BAUXXC" || a.Type != "tv" || a.Brand != "Samsung" || a.Firmware != "T-NKLBDEUC-1720.7" || a.FirmwareDate != "Nov 21 2023" {
		t.Errorf("%+v", a)
	}
	if len(a.Products) != 1 || a.Products[0].CPE != "cpe:2.3:a:apple:airplay_video_software_development_kit:3.5.0.244:*:*:*:*:*:*:*" {
		t.Errorf("%+v", a.Products)
	}
	d := Device{FP: &Fingerprint{Type: "speaker", OS: "Apple"}}
	applyAbout(&d, a)
	if d.FP.Type != "tv" || d.FP.OS != "Tizen" || d.FP.Model != a.Model {
		t.Errorf("паспорт: %+v", d.FP)
	}
	if (&DeviceAbout{}).addSamsung([]byte(`{"device":{"type":"Other"}}`)) {
		t.Error("чужое устройство принято за Samsung")
	}
}

// Ответ прислал сосед по сети: испорченный не должен ронять агента.
func TestBrokenBplist(t *testing.T) {
	good := tvInfo()
	for i := range good {
		parseBplist(good[:i])
		for _, x := range []byte{0, 1, 0x7F, 0xFF} {
			bad := slices.Clone(good)
			bad[i] = x
			parseBplist(bad)
		}
	}
}

func FuzzBplist(f *testing.F) {
	f.Add(tvInfo())
	f.Fuzz(func(t *testing.T, b []byte) { parseBplist(b) })
}

func TestModelQueries(t *testing.T) {
	for in, want := range map[string]string{
		"QE55Q60BAUXXC":     "QE55Q60BAUXXC QE55Q60B",
		"Samsung QE55Q60B":  "QE55Q60B",
		"UE40D7000LSXXC":    "UE40D7000LSXXC UE40D7000",
		"TP-Link Archer C7": "Archer C7",
		"Router":            "",
		"телевизор":         "",
	} {
		if got := strings.Join(modelQueries(in), " "); got != want {
			t.Errorf("%s: %q, нужно %q", in, got, want)
		}
	}
}

// Телевизор сверяем по SDK, модели, прошивке и марке, и одно с другим не путаем.
func TestTVIsCheckedByEverythingKnown(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asked = append(asked, q.Get("cpeName")+q.Get("keywordSearch"))
		id := ""
		if q.Has("cpeName") {
			id = `{"cve":{"id":"CVE-2025-0001"}}`
		} else if q.Get("keywordSearch") == "Samsung TV" {
			id = `{"cve":{"id":"CVE-2022-0001"}}`
		}
		w.Write([]byte(`{"vulnerabilities":[` + id + `]}`))
	}))
	defer srv.Close()
	a := &DeviceAbout{}
	a.addAirPlay(tvInfo())
	res, err := checkVulns(t.Context(), &nvdClient{url: srv.URL}, nil, vulnTarget{about: a, model: "QE55Q60BAUXXC", typ: "tv", brand: "Samsung"}, func(int, int) {})
	if err != nil || res.Error != "" {
		t.Fatal(err, res)
	}
	if got := strings.Join(asked[1:], "|"); got != "QE55Q60BAUXXC|QE55Q60B|T-NKLBDEUC|Samsung Smart TV|Samsung TV" {
		t.Errorf("запросы: %s", got)
	}
	if len(res.Vulns) != 2 || res.Vulns[0].ByModel || res.Vulns[0].Port != 7000 || !res.Vulns[1].Similar || !res.Vulns[1].ByModel {
		t.Errorf("%+v", res.Vulns)
	}
}
