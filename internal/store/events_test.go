package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestEventLog(t *testing.T) {
	s := open(t)
	must(t, s.AddEvent(Event{Time: now.Add(-48 * time.Hour), Kind: "device", MAC: "aa"}))
	must(t, s.AddEvent(Event{Time: now.Add(-time.Hour), Kind: "portclosed", Read: true}))
	must(t, s.AddEvent(Event{Time: now, Kind: "port", MAC: "aa"}))
	all, err := s.EventLog(now.Add(-72*time.Hour), 0, 10)
	must(t, err)
	if len(all) != 3 || all[0].Kind != "port" || all[2].MAC != "aa" {
		t.Fatalf("%+v", all)
	}
	if day, _ := s.EventLog(now.Add(-24*time.Hour), 0, 10); len(day) != 2 {
		t.Errorf("за сутки: %+v", day)
	}
	if fresh, _ := s.EventLog(now.Add(-72*time.Hour), all[1].ID, 10); len(fresh) != 1 {
		t.Errorf("новые: %+v", fresh)
	}
	if _, unread, _ := s.Events(10); unread != 2 {
		t.Errorf("запись только для журнала не считается непрочитанной: %d", unread)
	}
}

func TestEventDetails(t *testing.T) {
	s := open(t)
	id, err := s.InsertEvent(Event{Time: now, Kind: "suspicious", Details: &EventDetails{App: "a", PIDs: []int{7}, Ports: []string{"22"}}})
	must(t, err)
	e, err := s.Event(id)
	must(t, err)
	if e.Details == nil || e.Details.App != "a" || e.Details.PIDs[0] != 7 || e.Details.Ports[0] != "22" {
		t.Fatalf("%+v", e.Details)
	}
	must(t, s.SetEventDetails(id, EventDetails{App: "b", Proc: []byte(`{"name":"b"}`)}))
	if e, _ := s.Event(id); e.Details.App != "b" || string(e.Details.Proc) != `{"name":"b"}` {
		t.Errorf("%+v", e.Details)
	}
	if list, _, _ := s.Events(5); list[0].Details != nil {
		t.Error("в списке подробностей быть не должно")
	}
	plain, err := s.InsertEvent(Event{Time: now, Kind: "x"})
	must(t, err)
	if e, err := s.Event(plain); err != nil || e.Details != nil {
		t.Errorf("%+v %v", e, err)
	}
	if _, err := s.Event(999); err != ErrNoEvent {
		t.Errorf("%v", err)
	}
}

// База прошлой версии: в events нет колонок mac и details.
func TestOldEventsTableIsUpgraded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	must(t, err)
	_, err = db.Exec(`CREATE TABLE events (id INTEGER PRIMARY KEY, time INTEGER NOT NULL, kind TEXT NOT NULL,
		title TEXT NOT NULL, text TEXT NOT NULL, read INTEGER NOT NULL DEFAULT 0);
		INSERT INTO events (time,kind,title,text) VALUES (1,'device','a','b')`)
	must(t, err)
	must(t, db.Close())
	for range 2 { // второй раз колонка уже есть
		s, err := Open(path)
		must(t, err)
		if e, _, err := s.Events(5); err != nil || len(e) != 1 || e[0].MAC != "" {
			t.Errorf("%+v %v", e, err)
		}
		if e, err := s.Event(1); err != nil || e.Details != nil {
			t.Errorf("%+v %v", e, err)
		}
		must(t, s.Close())
	}
}

func TestDeviceMarks(t *testing.T) {
	s := open(t)
	must(t, s.SetDeviceMark("aa", MarkBlocked))
	if n, err := s.TrustDevices([]string{"aa", "bb", "cc"}); err != nil || n != 2 {
		t.Errorf("%d %v", n, err)
	}
	must(t, s.SetDeviceMark("cc", ""))
	m, err := s.DeviceMarks()
	must(t, err)
	if len(m) != 2 || m["aa"] != MarkBlocked || m["bb"] != MarkTrusted {
		t.Errorf("%v", m)
	}
}

func TestSpeeds(t *testing.T) {
	s := open(t)
	must(t, s.AddSpeed(Speed{At: now.Add(-400 * 24 * time.Hour), Down: 1}))
	must(t, s.AddSpeed(Speed{At: now, Down: 90.5, Up: 20, Ping: 9, Auto: true}))
	must(t, s.Prune(now))
	got, err := s.Speeds(10)
	must(t, err)
	if len(got) != 1 || got[0].Down != 90.5 || !got[0].Auto {
		t.Errorf("%+v", got)
	}
}
