package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "data", "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var now = time.Date(2026, 12, 11, 16, 30, 20, 0, time.Local)

func TestDatabaseIsPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "data", "pp.db")
	s, err := Open(p)
	must(t, err)
	defer s.Close()
	fi, err := os.Stat(p)
	must(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("права %v, нужны 0600: в базе история посещений", fi.Mode().Perm())
	}
}

func TestTrafficSumsMinutesAndRanksApps(t *testing.T) {
	s := open(t)
	m := now.Truncate(time.Minute)
	must(t, s.AddTraffic([]Traffic{{Minute: m, App: "Chrome", Rx: 100, Tx: 10}, {Minute: m, App: "Zoom", Rx: 5, Tx: 500}}))
	must(t, s.AddTraffic([]Traffic{{Minute: m, App: "Chrome", Rx: 50, Tx: 5}}))                          // та же минута складывается
	must(t, s.AddTraffic([]Traffic{{Minute: m.Add(-2 * time.Hour), App: "Старое", Rx: 9999, Tx: 9999}})) // вне часа

	h, err := s.History(now, Ranges["hour"], "")
	must(t, err)
	if len(h.Apps) != 2 || h.Apps[0].App != "Zoom" || h.Apps[1].Rx != 150 || h.Apps[1].Tx != 15 {
		t.Fatalf("программы: %+v", h.Apps)
	}
	if len(h.Buckets) != 60 {
		t.Fatalf("столбиков %d, нужно 60 вместе с пустыми", len(h.Buckets))
	}
	if b := h.Buckets[59]; b.Rx != 155 || b.Tx != 515 || !b.Time.Equal(m) {
		t.Errorf("последний столбик: %+v", b)
	}
	day, err := s.History(now, Ranges["day"], "")
	must(t, err)
	if len(day.Apps) != 3 || len(day.Buckets) != 48 {
		t.Errorf("за день: %d программ, %d столбиков", len(day.Apps), len(day.Buckets))
	}
}

// Сумма столбиков должна совпадать с суммой по программам на любом масштабе.
func TestHistoryBucketsMatchTotals(t *testing.T) {
	s := open(t)
	for i := range 7 * 24 * 6 {
		must(t, s.AddTraffic([]Traffic{{Minute: now.Add(-time.Duration(i) * 10 * time.Minute).Truncate(time.Minute), App: "A", Rx: 1, Tx: 2}}))
	}
	for name, r := range Ranges {
		h, err := s.History(now, r, "")
		must(t, err)
		var rx, tx uint64
		for _, b := range h.Buckets {
			rx, tx = rx+b.Rx, tx+b.Tx
		}
		if rx == 0 || rx != h.Apps[0].Rx || tx != h.Apps[0].Tx {
			t.Errorf("%s: столбики %d/%d, программы %d/%d", name, rx, tx, h.Apps[0].Rx, h.Apps[0].Tx)
		}
	}
}

func TestTypicalUpload(t *testing.T) {
	s := open(t)
	if v, err := s.TypicalUpload("A", now); err != nil || v != 0 {
		t.Fatalf("без истории: %v %v", v, err)
	}
	old := now.Add(-24 * time.Hour).Truncate(10 * time.Minute)
	must(t, s.AddTraffic([]Traffic{{Minute: old, App: "A", TxInet: 2 << 20}, {Minute: old.Add(20 * time.Minute), App: "A", TxInet: 4 << 20},
		{Minute: now.Truncate(time.Minute), App: "A", TxInet: 900 << 20}})) // текущая отправка не входит в «обычную»
	if v, _ := s.TypicalUpload("A", now); v != 3<<20 {
		t.Errorf("обычно %v, нужно %v", v, 3<<20)
	}
}

func TestJournalKeepsAndUpdatesConnection(t *testing.T) {
	s := open(t)
	c := &Conn{First: now.Add(-time.Minute), Last: now, App: "Chrome", Process: "Google Chrome Helper", PID: 7, Proto: "tcp4", RemoteAddr: "1.2.3.4", RemotePort: "443", Rx: 10, Open: true}
	must(t, s.SaveConns([]*Conn{c}))
	c.Rx, c.Site, c.Open = 99, "example.com", false
	must(t, s.SaveConns([]*Conn{c, {First: now, Last: now, Proto: "tcp4", RemoteAddr: "5.6.7.8", RemotePort: "80"}}))

	all, err := s.Journal(JournalQuery{Limit: 10})
	must(t, err)
	if len(all) != 2 {
		t.Fatalf("записей %d, нужно 2: обновление не должно создавать новую", len(all))
	}
	for _, q := range []string{"EXAMPLE", "chrome", "1.2.3"} {
		got, err := s.Journal(JournalQuery{Search: q, Limit: 10})
		must(t, err)
		if len(got) != 1 || got[0].Rx != 99 || got[0].Open {
			t.Errorf("поиск %q: %+v", q, got)
		}
	}
	if got, _ := s.Journal(JournalQuery{Search: "100%", Limit: 10}); len(got) != 0 {
		t.Error("% в поиске это обычный символ")
	}
	if got, _ := s.Journal(JournalQuery{Before: all[0].ID, Limit: 10}); len(got) != 1 {
		t.Errorf("следующая страница: %d записей", len(got))
	}
}

// После аварийной остановки агента «открытые» соединения уже закрыты.
func TestOpenClosesStaleConnections(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pp.db")
	s, err := Open(p)
	must(t, err)
	must(t, s.SaveConns([]*Conn{{First: now, Last: now, App: "A", Open: true}}))
	s.Close()
	s, err = Open(p)
	must(t, err)
	defer s.Close()
	if got, _ := s.Journal(JournalQuery{Limit: 1}); len(got) != 1 || got[0].Open {
		t.Errorf("%+v", got)
	}
}

func TestDevicesAreKnownPerNetwork(t *testing.T) {
	s := open(t)
	must(t, s.AddDevice("home", "aa", "iPhone", now))
	must(t, s.AddDevice("home", "aa", "iPhone", now.Add(time.Hour)))
	home, since, err := s.Devices("home")
	must(t, err)
	if !home["aa"] || len(home) != 1 || !since.Equal(now.Truncate(time.Second)) {
		t.Errorf("home: %v с %v", home, since)
	}
	if cafe, _, _ := s.Devices("cafe"); len(cafe) != 0 {
		t.Errorf("cafe: %v", cafe)
	}
}

func TestEventsUnread(t *testing.T) {
	s := open(t)
	must(t, s.AddEvent(Event{Time: now, Kind: "device", Title: "Новое устройство", Text: "iPhone"}))
	ev, unread, err := s.Events(10)
	must(t, err)
	if len(ev) != 1 || unread != 1 || ev[0].Text != "iPhone" {
		t.Fatalf("%+v %d", ev, unread)
	}
	must(t, s.MarkRead())
	if _, unread, _ = s.Events(10); unread != 0 {
		t.Errorf("непрочитанных %d", unread)
	}
}

func TestPrune(t *testing.T) {
	s := open(t)
	old := now.Add(-40 * 24 * time.Hour)
	must(t, s.AddTraffic([]Traffic{{Minute: old, App: "A", Rx: 1}, {Minute: now, App: "B", Rx: 1}}))
	must(t, s.SaveConns([]*Conn{{First: old, Last: old}, {First: now, Last: now}}))
	must(t, s.AddEvent(Event{Time: old}))
	must(t, s.Prune(now))
	j, _ := s.Journal(JournalQuery{Limit: 10})
	ev, _, _ := s.Events(10)
	var n int
	s.db.QueryRow(`SELECT count(*) FROM traffic`).Scan(&n)
	if len(j) != 1 || len(ev) != 0 || n != 1 {
		t.Errorf("осталось: журнал %d, события %d, трафик %d", len(j), len(ev), n)
	}
}

func TestTrafficRowsForExport(t *testing.T) {
	s := open(t)
	m := now.Truncate(time.Minute)
	must(t, s.AddTraffic([]Traffic{{Minute: m, App: "B", Rx: 1}, {Minute: m, App: "A", Rx: 2}, {Minute: m.Add(-time.Minute), App: "B", Rx: 3}, {Minute: m.Add(-2 * time.Hour), App: "B", Rx: 9}}))
	rows, err := s.TrafficRows(now, Ranges["hour"])
	must(t, err)
	if len(rows) != 3 || rows[0].Rx != 3 || rows[1].App != "A" || !rows[2].Minute.Equal(m) {
		t.Errorf("нужны строки по времени и программе: %+v", rows)
	}
}

func TestJournalWithoutLimit(t *testing.T) {
	s := open(t)
	for range 300 {
		must(t, s.SaveConns([]*Conn{{First: now, Last: now}}))
	}
	if all, err := s.Journal(JournalQuery{Limit: NoLimit}); err != nil || len(all) != 300 {
		t.Errorf("%d записей, %v", len(all), err)
	}
}

func TestDeviceNamesSurviveRestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pp.db")
	s, err := Open(p)
	must(t, err)
	must(t, s.SetDeviceName("aa", "Телефон"))
	must(t, s.SetDeviceName("aa", "Телефон Ани"))
	must(t, s.SetDeviceName("bb", "ТВ"))
	must(t, s.SetDeviceName("bb", "")) // пустое имя удаляет
	s.Close()
	s, err = Open(p)
	must(t, err)
	defer s.Close()
	if n, err := s.DeviceNames(); err != nil || len(n) != 1 || n["aa"] != "Телефон Ани" {
		t.Errorf("%v %v", n, err)
	}
}

func TestQualityBucketsAndRecent(t *testing.T) {
	s := open(t)
	m := now.Truncate(time.Minute)
	must(t, s.AddQuality([]Quality{{Minute: m, Target: "router", Sent: 10, Lost: 0, SumMs: 50, MaxMs: 9}}))
	must(t, s.AddQuality([]Quality{{Minute: m, Target: "router", Sent: 10, Lost: 10}, // та же минута: складывается
		{Minute: m, Target: "internet", Sent: 4, Lost: 4},
		{Minute: m.Add(-30 * time.Minute), Target: "internet", Sent: 2, SumMs: 80, MaxMs: 60}}))
	q, err := s.QualityHistory(now, Ranges["hour"])
	must(t, err)
	if len(q.Buckets) != 60 {
		t.Fatalf("столбиков %d", len(q.Buckets))
	}
	last := q.Buckets[59]
	if r := last.Router; r.Sent != 20 || r.Lost != 10 || r.AvgMs == nil || *r.AvgMs != 5 || r.MaxMs != 9 {
		t.Errorf("роутер: %+v", r)
	}
	if i := last.Internet; i.Lost != 4 || i.AvgMs != nil {
		t.Errorf("без ответов задержки нет: %+v", i)
	}
	if q.Recent.Internet.Sent != 4 || *q.Buckets[29].Internet.AvgMs != 40 {
		t.Errorf("за последние минуты: %+v, полчаса назад: %+v", q.Recent, q.Buckets[29])
	}
}

func TestAutoNameRoundTrip(t *testing.T) {
	s := open(t)
	if err := s.SaveAutoName("aa:bb:cc:dd:ee:ff", "POCO-F5", "android-dhcp-14", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Пустые значения не затирают уже известные.
	if err := s.SaveAutoName("aa:bb:cc:dd:ee:ff", "", "android-dhcp-15", time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := s.AutoNames()
	if err != nil {
		t.Fatal(err)
	}
	a := got["aa:bb:cc:dd:ee:ff"]
	if a.Host != "POCO-F5" || a.Vendor != "android-dhcp-15" {
		t.Errorf("round-trip: имя=%q vendor=%q", a.Host, a.Vendor)
	}
}

func TestDeviceTypeRoundTrip(t *testing.T) {
	s := open(t)
	if err := s.SetDeviceType("aa:bb:cc:dd:ee:ff", "camera"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DeviceTypes(); got["aa:bb:cc:dd:ee:ff"] != "camera" {
		t.Errorf("тип не сохранился: %v", got)
	}
	// Пустой тип удаляет запись.
	if err := s.SetDeviceType("aa:bb:cc:dd:ee:ff", ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DeviceTypes(); len(got) != 0 {
		t.Errorf("пустой тип должен был удалить запись: %v", got)
	}
}

func TestDeviceModelRoundTrip(t *testing.T) {
	s := open(t)
	must(t, s.SetDeviceModel("m1", "QE55Q60B"))
	if got, err := s.DeviceModels(); err != nil || got["m1"] != "QE55Q60B" {
		t.Errorf("модель не сохранилась: %v, %v", got, err)
	}
	must(t, s.SetDeviceModel("m1", ""))
	if got, _ := s.DeviceModels(); len(got) != 0 {
		t.Errorf("пустая модель должна удалить запись: %v", got)
	}
}

func TestDeviceChecksAndCache(t *testing.T) {
	s := open(t)
	if n, err := s.FirstNet(); n != "" || err != nil {
		t.Errorf("первая сеть %q, %v", n, err)
	}
	must(t, s.SaveDevCheck("m1", []byte(`{"a":1}`), now))
	must(t, s.SaveDevCheck("m1", []byte(`{"a":2}`), now))
	must(t, s.SaveDevCheck("old", []byte(`{}`), now.Add(-32*24*time.Hour)))
	must(t, s.SaveVulnCache("q", []byte(`[]`), now))
	must(t, s.SetAutoCheck("n1", true))
	must(t, s.SetAutoCheck("n1", false))
	must(t, s.Prune(now))
	checks, err := s.DevChecks()
	must(t, err)
	if len(checks) != 1 || string(checks["m1"]) != `{"a":2}` {
		t.Errorf("проверки: %v", checks)
	}
	if b, at, ok := s.VulnCache("q"); !ok || string(b) != "[]" || at.Unix() != now.Unix() {
		t.Errorf("кеш: %s %v %v", b, at, ok)
	}
	if _, _, ok := s.VulnCache("другой"); ok {
		t.Error("нашёлся ответ на чужой запрос")
	}
	nets, err := s.AutoCheckNets()
	must(t, err)
	if on, ok := nets["n1"]; !ok || on {
		t.Errorf("сети: %v", nets)
	}
}

func TestJournalFilters(t *testing.T) {
	s := open(t)
	old := now.Add(-3 * time.Hour)
	must(t, s.SaveConns([]*Conn{
		{First: now, Last: now, App: "Google Chrome", Proto: "tcp4", RemoteAddr: "203.0.113.4", RemotePort: "443", Site: "example.com", Rx: 5 << 20, Open: true},
		{First: now, Last: now, App: "Google Drive", Proto: "udp6", RemoteAddr: "2001:db8::1", RemotePort: "4430"},
		{First: old, Last: old, App: "Files", Proto: "tcp4", RemoteAddr: "192.168.0.9", RemotePort: "445"},
		{First: old, Last: old, App: "AirPlay", Proto: "tcp6", RemoteAddr: "fe80::1%en0", RemotePort: "7000"},
	}))
	cases := []struct {
		q    JournalQuery
		want string
	}{
		{JournalQuery{}, "AirPlay,Files,Google Drive,Google Chrome"},
		{JournalQuery{Search: "google"}, "Google Drive,Google Chrome"},
		{JournalQuery{Search: "example google"}, "Google Chrome"},
		{JournalQuery{Search: "google -drive"}, "Google Chrome"},
		{JournalQuery{Search: ":443"}, "Google Chrome"},
		{JournalQuery{Search: "-:443"}, "AirPlay,Files,Google Drive"},
		{JournalQuery{Search: "' OR 1=1"}, ""},
		{JournalQuery{Proto: "tcp"}, "AirPlay,Files,Google Chrome"},
		{JournalQuery{Proto: "udp"}, "Google Drive"},
		{JournalQuery{Scope: "lan"}, "AirPlay,Files"},
		{JournalQuery{Scope: "internet"}, "Google Drive,Google Chrome"},
		{JournalQuery{OpenOnly: true}, "Google Chrome"},
		{JournalQuery{Since: now.Add(-time.Hour)}, "Google Drive,Google Chrome"},
		{JournalQuery{MinBytes: 1 << 20}, "Google Chrome"},
		{JournalQuery{Search: "google", Proto: "tcp", Scope: "lan"}, ""},
	}
	for _, c := range cases {
		c.q.Limit = NoLimit
		conns, err := s.Journal(c.q)
		must(t, err)
		var apps []string
		for _, x := range conns {
			apps = append(apps, x.App)
		}
		if got := strings.Join(apps, ","); got != c.want {
			t.Errorf("%+v: %q, нужно %q", c.q, got, c.want)
		}
	}
}

func TestOneAppOnly(t *testing.T) {
	s, now := open(t), time.Now()
	if err := s.AddTraffic([]Traffic{{Minute: now.Truncate(time.Minute), App: "claude", Rx: 1, Tx: 2}, {Minute: now.Truncate(time.Minute), App: "Claude", Rx: 10, Tx: 20}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveConns([]*Conn{{First: now, Last: now, App: "claude", RemoteAddr: "192.0.2.1"}, {First: now, Last: now, App: "Claude", RemoteAddr: "192.0.2.2"}}); err != nil {
		t.Fatal(err)
	}
	h, err := s.History(now, Ranges["hour"], "claude")
	if err != nil || len(h.Apps) != 1 || h.Apps[0].Rx != 1 {
		t.Fatalf("история программы: %+v %v", h.Apps, err)
	}
	var rx uint64
	for _, b := range h.Buckets {
		rx += b.Rx
	}
	if rx != 1 {
		t.Fatalf("в столбиках чужой трафик: %d", rx)
	}
	f, err := s.AnalyzeFlows(now, Ranges["hour"], "claude")
	if err != nil || len(f) != 1 || f[0].Addr != "192.0.2.1" {
		t.Fatalf("адресаты программы: %+v %v", f, err)
	}
}
