package collector

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestCameraHintLevels(t *testing.T) {
	cases := []struct {
		name string
		s    camSigns
		want string // "", possible, likely
	}{
		{"nothing", camSigns{vendor: "Apple, Inc.", ports: []int{80, 443}}, ""},
		{"rtsp port", camSigns{ports: []int{80, 554}}, "likely"},
		{"rtsp alt port", camSigns{ports: []int{8554}}, "likely"},
		{"dahua port", camSigns{ports: []int{37777}}, "likely"},
		{"onvif reply", camSigns{onvifSeen: true, onvif: "C200"}, "likely"},
		{"upnp camera type", camSigns{upnpType: "urn:schemas-upnp-org:device:DigitalSecurityCamera:1"}, "likely"},
		{"hikvision MAC only", camSigns{vendor: "Hangzhou Hikvision Digital Technology Co.,Ltd."}, "possible"},
		{"camera name only", camSigns{names: []string{"Tapo_C200_1A2B"}}, "possible"},
		{"tapo plug is no camera", camSigns{names: []string{"Tapo_P100"}}, ""},
		{"port 2020 alone is weak", camSigns{ports: []int{2020}}, ""},
		{"port 2020 and name", camSigns{ports: []int{2020}, names: []string{"Tapo_C210"}}, "likely"},
		{"hikvision web redirect", camSigns{ports: []int{80}, web: []string{"/doc/page/login.asp?_1700000000"}}, "likely"},
		{"web server banner", camSigns{web: []string{"App-webs/"}}, "likely"},
		{"title says NVR", camSigns{web: []string{"NVR"}}, "possible"},
		{"router web", camSigns{web: []string{"lighttpd", "Keenetic Web"}}, ""},
		{"word inside other word", camSigns{names: []string{"Macbook-Scamander"}}, ""},
	}
	for _, c := range cases {
		h := cameraHint(c.s)
		got := ""
		if h != nil {
			got = h.Level
			if len(h.Reasons) == 0 {
				t.Errorf("%s: no reasons", c.name)
			}
		}
		if got != c.want {
			t.Errorf("%s: level %q, want %q (%v)", c.name, got, c.want, h)
		}
	}
}

func TestCameraHintReasons(t *testing.T) {
	h := cameraHint(camSigns{ports: []int{554}, vendor: "Dahua Technology"})
	if h == nil || h.Level != "likely" {
		t.Fatalf("hint %+v", h)
	}
	if !slices.Contains(h.Reasons, "открыт порт 554 (RTSP, видеопоток)") || !slices.Contains(h.Reasons, "MAC-адрес производителя камер: Dahua") {
		t.Errorf("reasons %q", h.Reasons)
	}
}

func TestApplyCamera(t *testing.T) {
	// Неизвестный тип становится камерой, если признаки сильные.
	d := &Device{FP: &Fingerprint{Type: "iot", Confidence: "похоже", Services: []Service{{Port: 554}}}}
	applyCamera(d, nil)
	if d.Camera == nil || d.FP.Type != "camera" || d.FP.TypeLabel != "Камера" {
		t.Errorf("iot with RTSP: camera %+v, fp %+v", d.Camera, d.FP)
	}

	// Точно определённый тип не меняем, но пометку показываем.
	d = &Device{FP: &Fingerprint{Type: "nas", Confidence: "точно", Services: []Service{{Port: 554}}}}
	applyCamera(d, nil)
	if d.Camera == nil || d.FP.Type != "nas" {
		t.Errorf("nas with RTSP: camera %+v, type %q", d.Camera, d.FP.Type)
	}

	// Слабый признак: пометка «может быть», тип не трогаем.
	d = &Device{Vendor: "Hangzhou Hikvision Digital Technology"}
	applyCamera(d, nil)
	if d.Camera == nil || d.Camera.Level != "possible" || d.FP != nil {
		t.Errorf("hikvision MAC: camera %+v, fp %+v", d.Camera, d.FP)
	}

	// Человек сказал, что это не камера: пометки нет.
	d = &Device{FP: &Fingerprint{Services: []Service{{Port: 554}}}}
	applyManualType(d, "nas")
	applyCamera(d, nil)
	if d.Camera != nil {
		t.Errorf("manual nas: camera %+v", d.Camera)
	}

	// Человек сказал «камера»: пометка есть, даже без признаков.
	d = &Device{}
	applyManualType(d, "camera")
	applyCamera(d, nil)
	if d.Camera == nil || d.Camera.Level != "likely" {
		t.Errorf("manual camera: %+v", d.Camera)
	}

	// Порты и баннеры из ручной проверки тоже считаются.
	d = &Device{}
	applyCamera(d, &DevCheck{Ports: &PortScan{Ports: []OpenPort{{Port: 80, Banner: "DNVRS-Webs"}}}})
	if d.Camera == nil || d.Camera.Level != "likely" {
		t.Errorf("check banner: %+v", d.Camera)
	}
	// UDP-порт 554 не RTSP по TCP: не считаем.
	d = &Device{}
	applyCamera(d, &DevCheck{Ports: &PortScan{Ports: []OpenPort{{Port: 554, Proto: "udp"}}}})
	if d.Camera != nil {
		t.Errorf("udp 554: %+v", d.Camera)
	}
}

func TestOnvifReply(t *testing.T) {
	reply := `<SOAP-ENV:Envelope><SOAP-ENV:Body><d:ProbeMatches><d:ProbeMatch>
<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/TP-IPC onvif://www.onvif.org/hardware/C200 onvif://www.onvif.org/location/</d:Scopes>
</d:ProbeMatch></d:ProbeMatches></SOAP-ENV:Body></SOAP-ENV:Envelope>`
	desc, ok := onvifReply([]byte(reply))
	if !ok || desc != "TP-IPC C200" {
		t.Errorf("onvif: %q %v", desc, ok)
	}
	if _, ok := onvifReply([]byte(`<d:ProbeMatches><d:Types>wsdp:Device pub:Computer</d:Types></d:ProbeMatches>`)); ok {
		t.Error("windows computer taken for a camera")
	}
	p := string(wsdProbe())
	if !strings.Contains(p, "dn:NetworkVideoTransmitter") || strings.Count(p, "uuid:") != 1 {
		t.Errorf("probe %s", p)
	}
}

func TestWebIdent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.Method != http.MethodGet {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("must not send credentials")
		}
		w.Header().Set("Server", "App-webs/")
		w.Header().Set("Location", "/doc/page/login.asp")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	// 127.0.0.1 не приватный: webIdent такие адреса не трогает.
	if got := webIdent(context.Background(), host, atoi(port)); got != nil {
		t.Errorf("loopback asked: %q", got)
	}
	got := readWebIdent(context.Background(), srv.URL+"/")
	if !slices.Equal(got, []string{"App-webs/", "/doc/page/login.asp"}) {
		t.Errorf("ident %q", got)
	}
	if h := cameraHint(camSigns{web: got}); h == nil || h.Level != "likely" {
		t.Errorf("hint %+v", h)
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// Причины пометки показываются на странице и должны быть переведены.
func TestCameraTextsAreTranslated(t *testing.T) {
	b, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{"ответило на поиск ONVIF как видеокамера", "UPnP: тип устройства — камера", "MAC-адрес производителя камер:",
		"веб-интерфейс или ответ устройства похож на камеру:", "ответ устройства упоминает камеру:", "имя или модель похожи на камеру:",
		"тип «камера» задан вручную", "признаки камеры"}
	for _, p := range camPorts {
		texts = append(texts, p.reason)
	}
	for _, p := range probePorts {
		texts = append(texts, p.name)
	}
	for _, s := range texts {
		if strings.ContainsFunc(s, func(r rune) bool { return r >= 'А' && r <= 'я' }) && !strings.Contains(string(b), "\n  "+strconv.Quote(s)+": ") {
			t.Errorf("нет перевода: %q", s)
		}
	}
}
