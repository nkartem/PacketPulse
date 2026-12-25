package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
)

func TestOldEventDetails(t *testing.T) {
	for _, c := range []struct{ kind, text, app, addr, port string }{
		{"suspicious", "Some App → 192.0.2.9 · разных портов за минуту: 20", "Some App", "192.0.2.9", ""},
		{"suspicious", "Evil → 203.0.113.5:23 · небезопасный порт: Telnet (открытый вход без шифрования)", "Evil", "203.0.113.5", "23"},
		{"suspicious", "Evil → [2001:db8::5]:23 · небезопасный порт: Telnet", "Evil", "2001:db8::5", "23"},
		{"suspicious", "worm · порт 22 · разных адресов за минуту: 30", "worm", "", "22"},
		{"suspicious", "192.0.2.7 → порт 22 (SSH) · соединений за 5 минут: 12", "", "192.0.2.7", "22"},
		{"suspicious", "App → site.example:8443 · каждые 1 мин, раз: 20", "App", "", ""},
		{"suspicious", "203.0.113.9 → этот Mac · /a", "", "", ""},
		{"suspicious", "этот Mac → shop.example · /a", "", "", ""},
		{"upload", "Back: up: 200 MB за 10 минут, обычно около 3 MB", "Back: up", "", ""},
		{"upload", "Backup: 1.5 GB за 10 минут", "Backup", "", ""},
		{"autostart", "com.example · /Applications/Foo.app/Contents/MacOS/foo", "Foo", "", ""},
		{"device", "Tablet · 192.0.2.7", "", "", ""},
	} {
		d := oldDetails(store.Event{Kind: c.kind, Text: c.text})
		if d.App != c.app || d.Addr != c.addr || d.Port != c.port {
			t.Errorf("%s: %+v", c.text, d)
		}
	}
}

func TestEventItemAPI(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().Truncate(time.Second)
	conn := func(app, addr, port string, tx uint64, ago time.Duration) *store.Conn {
		return &store.Conn{First: now.Add(-ago), Last: now.Add(-ago), App: app, Process: app, Proto: "tcp4", RemoteAddr: addr, RemotePort: port, Tx: tx}
	}
	if err := st.SaveConns([]*store.Conn{conn("scan", "192.0.2.9", "22", 1, 10*time.Second), conn("scan", "192.0.2.9", "23", 5, 10*time.Second),
		conn("scan", "192.0.2.90", "80", 5, 10*time.Second), conn("scan", "192.0.2.9", "80", 5, time.Hour), conn("other", "192.0.2.9", "443", 5, 0)}); err != nil {
		t.Fatal(err)
	}
	from := now.Add(-20 * time.Second)
	fresh, _ := st.InsertEvent(store.Event{Time: now, Kind: "suspicious", Title: "Похоже на перебор портов", Text: "x",
		Details: &store.EventDetails{App: "scan", PIDs: []int{5}, Addr: "192.0.2.9", MAC: "02:00:00:00:00:09", Ports: []string{"22", "23", "161/udp"}, From: &from}})
	old, _ := st.InsertEvent(store.Event{Time: now, Kind: "suspicious", Title: "Похоже на перебор портов", Text: "scan → 192.0.2.9 · разных портов за минуту: 20"})

	h := http.NewServeMux()
	rulesRoutes(h, collector.New(time.Minute), st, func() collector.LANInfo {
		return collector.LANInfo{Devices: []collector.Device{{IP: "192.0.2.9", MAC: "02:00:00:00:00:01", Name: "Новый хозяин адреса"},
			{IP: "192.0.2.10", MAC: "02:00:00:00:00:09", Custom: "Принтер"}}}
	})
	get := func(id string, v any) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/events/item?id="+id, nil))
		if v != nil {
			if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code
	}
	var it eventItem
	if get(strconv.FormatInt(fresh, 10), &it); it.Old || !it.Journal || len(it.Links) != 2 || it.Links[0].Port != "23" || len(it.Ports) != 3 || it.Ports[1].Risk != "bad" || it.Ports[2].Name != "" {
		t.Errorf("%+v", it)
	}
	// Устройство ищем по MAC: адрес уже у другого.
	if it.Device == nil || it.Device.Name != "Принтер" || it.Device.Guess {
		t.Errorf("устройство: %+v", it.Device)
	}
	it = eventItem{}
	if get(strconv.FormatInt(old, 10), &it); !it.Old || len(it.Links) != 2 || it.Event.Details.App != "scan" || it.Device == nil || !it.Device.Guess {
		t.Errorf("старое событие: %+v", it)
	}
	if c := get("999", nil); c != http.StatusNotFound {
		t.Errorf("нет события: %d", c)
	}
	if c := get("x", nil); c != http.StatusBadRequest {
		t.Errorf("неверный номер: %d", c)
	}
}
