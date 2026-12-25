package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
)

func TestRulesAPI(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const mac = "02:00:00:00:00:01"
	st.AddEvent(store.Event{Time: time.Now().AddDate(0, 0, -3), Kind: "device", Title: "старое"})
	st.AddEvent(store.Event{Time: time.Now(), Kind: "device", Title: "новое", MAC: mac})
	h := http.NewServeMux()
	rulesRoutes(h, collector.New(time.Minute), st, func() collector.LANInfo {
		marks, _ := st.DeviceMarks()
		devs := []collector.Device{{MAC: mac, Online: true}, {MAC: "02:00:00:00:00:02", Online: true}, {MAC: "02:00:00:00:00:03"},
			{MAC: "02:00:00:00:00:04", Online: true, IsSelf: true}}
		for i := range devs {
			devs[i].Mark = marks[devs[i].MAC]
		}
		return collector.LANInfo{Devices: devs}
	})
	call := func(method, path, ctype, body string, v any) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", ctype)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if v != nil {
			if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
		return w.Code
	}
	const js = "application/json"

	if code := call("POST", "/api/lan/mark", js, `{"mac":"2:0:0:0:0:1","mark":"trusted"}`, nil); code != 200 {
		t.Errorf("пометка: %d", code)
	}
	var log struct {
		Events  []store.Event
		Devices map[string]eventDevice
	}
	if call("GET", "/api/events/log?days=1", "", "", &log); len(log.Events) != 1 || log.Events[0].MAC != mac || log.Devices[mac].Mark != "trusted" {
		t.Errorf("журнал за сутки: %+v", log)
	}
	if call("GET", "/api/events/log?days=31", "", "", &log); len(log.Events) != 2 {
		t.Errorf("журнал за месяц: %+v", log)
	}

	var rules struct {
		Mode              string
		Trusted, Unmarked int
	}
	if call("GET", "/api/notify", "", "", &rules); rules.Mode != "all" || rules.Trusted != 1 {
		t.Errorf("правила сначала: %+v", rules)
	}
	if call("POST", "/api/notify", js, `{"mode":"unknown"}`, &rules); rules.Mode != "unknown" {
		t.Errorf("правила: %+v", rules)
	}
	// Отмечаем только тех, кто в сети и без пометки, но не сам Mac.
	if call("POST", "/api/lan/mark/online", js, `{}`, nil); rules.Unmarked != 1 {
		t.Errorf("без пометки: %+v", rules)
	}
	if call("GET", "/api/notify", "", "", &rules); rules.Trusted != 2 || rules.Unmarked != 0 {
		t.Errorf("доверяем всем в сети: %+v", rules)
	}

	var speed struct {
		Every int
		Next  *time.Time
		Tests []store.Speed
	}
	if call("GET", "/api/speed", "", "", &speed); speed.Every != 0 || speed.Next != nil || speed.Tests == nil {
		t.Errorf("тест скорости сам не запускается: %+v", speed)
	}
	if call("POST", "/api/speed", js, `{"every":12}`, &speed); speed.Every != 12 || speed.Next == nil || time.Until(*speed.Next) < 11*time.Hour {
		t.Errorf("расписание: %+v", speed)
	}

	for name, c := range map[string][3]string{
		"не JSON":            {"/api/lan/mark", "text/plain", `{"mac":"` + mac + `","mark":"blocked"}`},
		"чужая пометка":      {"/api/lan/mark", js, `{"mac":"` + mac + `","mark":"friend"}`},
		"плохой MAC":         {"/api/lan/mark", js, `{"mac":"x","mark":""}`},
		"режим":              {"/api/notify", js, `{"mode":"none"}`},
		"часто":              {"/api/speed", js, `{"every":1}`},
		"без every":          {"/api/speed", js, `{}`},
		"тест чужим сайтом":  {"/api/speed/run", "text/plain", `{}`},
		"доверие всем извне": {"/api/lan/mark/online", "text/plain", `{}`},
	} {
		if code := call("POST", c[0], c[1], c[2], nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := call("GET", "/api/events/log?days=400", "", "", nil); code != 400 {
		t.Errorf("слишком большой период: %d", code)
	}
}
