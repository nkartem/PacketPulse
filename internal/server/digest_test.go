package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

func newDigests(t *testing.T) *Digests {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	d := NewDigests(collector.New(time.Minute), st, &wire.Session{})
	// Настоящие автозапуск и сеть этого компьютера тесту не нужны.
	d.src.attacks.load = func(context.Context) ([]wire.Attack, bool) { return nil, true }
	d.src.fixes.load = func(context.Context) ([]collector.Fix, bool) { return nil, true }
	d.src.autostart.load = func(context.Context) ([]collector.AutostartItem, bool) { return nil, true }
	return d
}

func TestDigestDue(t *testing.T) {
	at := func(day, h, m int) time.Time { return time.Date(2026, 3, day, h, m, 0, 0, time.Local) }
	for name, c := range map[string]struct {
		cf   digestConf
		now  time.Time
		from time.Time // нулевое: ещё не пора
	}{
		"выключена":                {digestConf{Time: "20:00"}, at(5, 21, 0), time.Time{}},
		"рано":                     {digestConf{On: true, Time: "20:00", Changed: at(5, 9, 0).Unix()}, at(5, 19, 59), time.Time{}},
		"первая за сутки":          {digestConf{On: true, Time: "20:00", Changed: at(5, 9, 0).Unix()}, at(5, 20, 0), at(4, 20, 0)},
		"включили после времени":   {digestConf{On: true, Time: "20:00", Changed: at(5, 21, 0).Unix()}, at(5, 22, 0), time.Time{}},
		"уже отправлена":           {digestConf{On: true, Time: "20:00", Sent: at(5, 20, 0).Unix()}, at(5, 23, 0), time.Time{}},
		"продолжает прошлую":       {digestConf{On: true, Time: "20:00", Sent: at(4, 20, 1).Unix()}, at(5, 20, 0), at(4, 20, 1)},
		"Mac спал в 20:00":         {digestConf{On: true, Time: "20:00", Sent: at(4, 20, 0).Unix()}, at(6, 9, 0), at(4, 20, 0)},
		"Mac был выключен две нед": {digestConf{On: true, Time: "20:00", Sent: at(1, 20, 0).Unix()}, at(15, 21, 0), at(14, 21, 0)},
		"плохое время":             {digestConf{On: true, Time: "вечером"}, at(5, 21, 0), time.Time{}},
	} {
		from, ok := c.cf.due(c.now)
		if ok == c.from.IsZero() || ok && !from.Equal(c.from) {
			t.Errorf("%s: %v, %v; нужно %v", name, from, ok, c.from)
		}
	}
}

func TestDigestTick(t *testing.T) {
	d := newDigests(t)
	now := time.Date(2026, 3, 5, 20, 0, 5, 0, time.Local)
	ago := func(h int) time.Time { return now.Add(-time.Duration(h) * time.Hour) }
	for _, e := range []store.Event{
		{Time: ago(30), Kind: "device", Title: "Новое устройство в сети", Text: "вчерашнее"},
		{Time: ago(5), Kind: "device", Title: "Новое устройство в сети", Text: "Test-Phone"},
		{Time: ago(4), Kind: "port", Title: "На устройстве открылся порт", Text: "23"},
		{Time: ago(3), Kind: "offline", Title: "Пропал интернет"},
		{Time: ago(2), Kind: "camera", Title: "Включилась камера"},
	} {
		if err := d.st.AddEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	conn := func(addr, port, site string) *store.Conn {
		return &store.Conn{First: ago(1), Last: ago(1), App: "tool", Proto: "tcp4", RemoteAddr: addr, RemotePort: port, Site: site, Rx: 10, Tx: 20}
	}
	if err := d.st.SaveConns([]*store.Conn{conn("198.51.100.7", "23", ""), conn("198.51.100.8", "443", "www.youtube.com")}); err != nil {
		t.Fatal(err)
	}
	if err := d.save(digestConf{On: true, Time: "20:00", Changed: ago(10).Unix()}); err != nil {
		t.Fatal(err)
	}
	var sent []store.Event
	emit := func(e store.Event) { sent = append(sent, e) }
	for range 2 { // второй раз в тот же день молчит
		if err := d.tick(context.Background(), now, emit); err != nil {
			t.Fatal(err)
		}
	}
	if len(sent) != 1 || sent[0].Kind != "digest" || sent[0].Text != "новых устройств: 1 · открылось портов: 1 · подозрительных связей: 1" {
		t.Fatalf("уведомления: %+v", sent)
	}
	list, err := d.st.Digests()
	if err != nil || len(list) != 1 || list[0].At != now.Unix() {
		t.Fatalf("список: %+v, %v", list, err)
	}
	b, _ := d.st.Digest(list[0].ID)
	var dg digest
	if err := json.Unmarshal(b, &dg); err != nil {
		t.Fatal(err)
	}
	if len(dg.Devices) != 1 || dg.Devices[0].Text != "Test-Phone" || dg.Offline != 1 || len(dg.Links) != 1 || dg.Links[0].Port != "23" || len(dg.Autostart) != 0 {
		t.Errorf("сводка: %s", b)
	}
	if (digest{}).text() != "Ничего нового: сеть работала как обычно" {
		t.Error("пустая сводка")
	}
}

func TestDigestAPI(t *testing.T) {
	d := newDigests(t)
	mux := http.NewServeMux()
	digestRoutes(mux, d)
	do := func(method, url, ct, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		r.Header.Set("Content-Type", ct)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := do("GET", "/api/digest", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"on":false`) || !strings.Contains(w.Body.String(), `"time":"20:00"`) {
		t.Errorf("по умолчанию: %d %s", w.Code, w.Body)
	}
	for _, bad := range []string{`{}`, `{"on":true}`, `{"on":true,"time":"25:00"}`, `{"on":true,"time":"8:00"}`, `x`} {
		if w := do("POST", "/api/digest", "application/json", bad); w.Code != 400 {
			t.Errorf("%s: код %d", bad, w.Code)
		}
	}
	if w := do("POST", "/api/digest", "text/plain", `{"on":true,"time":"08:30"}`); w.Code != 400 {
		t.Errorf("не JSON: код %d", w.Code)
	}
	if w := do("POST", "/api/digest", "application/json", `{"on":true,"time":"08:30"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"08:30"`) {
		t.Errorf("включение: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/digest/show", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"devices":[]`) {
		t.Errorf("сейчас: %d %s", w.Code, w.Body)
	}
	for _, id := range []string{"7", "x"} {
		if w := do("GET", "/api/digest/show?id="+id, "", ""); w.Code != 404 {
			t.Errorf("id=%s: код %d", id, w.Code)
		}
	}
}

func TestAnalysisBrands(t *testing.T) {
	flows := []store.Flow{
		{App: "a", Addr: "198.51.100.1", Port: "443", Site: "x.googlevideo.com", Rx: 1 << 20},
		{App: "a", Addr: "198.51.100.2", Port: "443", Rx: 1 << 21},
		{App: "a", Addr: "198.51.100.3", Port: "443", Rx: 5},
		{App: "a", Addr: "192.168.1.5", Port: "443", Site: "youtube.com", Rx: 5},
	}
	asn := func(ip string) collector.IPInfo { return collector.IPInfo{ASN: "1", ASName: "NETFLIX-ASN, US"} }
	host := func(ip string) string {
		if ip == "198.51.100.3" {
			return "edge.whatsapp.net"
		}
		return ""
	}
	a := buildAnalysis("day", 0, flows, lookups{asn, host})
	got := map[string]string{}
	for _, f := range a.Flows {
		got[f.Addr] = f.Brand + "/" + f.BrandBy
	}
	want := map[string]string{"198.51.100.1": "YouTube/site", "198.51.100.2": "Netflix/owner", "198.51.100.3": "WhatsApp/site", "192.168.1.5": "/"}
	for ip, w := range want {
		if got[ip] != w {
			t.Errorf("%s: %q, нужно %q", ip, got[ip], w)
		}
	}
	if len(a.Brands) != 3 || a.Brands[0].Name != "Netflix" {
		t.Errorf("сервисы: %+v", a.Brands)
	}
	// Сводка владельцев адресов не спрашивает.
	if a := buildAnalysis("", 0, flows, lookups{}); a.Flows[0].ASName != "" {
		t.Error("без asn владельца быть не должно")
	}
}
