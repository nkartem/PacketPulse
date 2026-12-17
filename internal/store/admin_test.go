package store

import (
	"errors"
	"testing"
	"time"
)

func TestInfoDescribesTables(t *testing.T) {
	s := open(t)
	must(t, s.AddTraffic([]Traffic{{Minute: now.Add(-48 * time.Hour), App: "Safari", Rx: 1}, {Minute: now, App: "Safari", Rx: 2}}))
	info, err := s.Info()
	must(t, err)
	if info.Path == "" || info.FileBytes == 0 || info.PageSize == 0 || info.Pages == 0 {
		t.Errorf("файл базы не описан: %+v", info)
	}
	byName := map[string]TableInfo{}
	for _, tb := range info.Tables {
		byName[tb.Name] = tb
	}
	tr, ok := byName["traffic"]
	if !ok || tr.Rows != 2 || !tr.Cleanable || tr.Title == "" || tr.Bytes == 0 || tr.KeepDays != 31 {
		t.Fatalf("traffic: %+v", tr)
	}
	if !tr.Oldest.Equal(now.Add(-48*time.Hour).Truncate(time.Second)) || !tr.Newest.Equal(now.Truncate(time.Second)) {
		t.Errorf("traffic: даты %v…%v", tr.Oldest, tr.Newest)
	}
	if len(tr.Columns) != 5 || tr.Columns[0].Name != "minute" || !tr.Columns[0].PK || tr.Columns[2].Type != "INTEGER" {
		t.Errorf("колонки traffic: %+v", tr.Columns)
	}
	if c := byName["conns"]; len(c.Indexes) != 1 || c.Indexes[0] != "conns_last" {
		t.Errorf("индексы conns: %+v", c.Indexes)
	}
	if n := byName["names"]; n.Cleanable || n.Title == "" {
		t.Errorf("имена, которые задал владелец, чистить нельзя: %+v", n)
	}
	for _, tb := range info.Tables {
		if tb.Title == "" {
			t.Errorf("у таблицы %s нет описания для окна «Управление БД»", tb.Name)
		}
	}
}

func TestCleanDeletesOnlyOldRowsOfChosenKinds(t *testing.T) {
	s := open(t)
	old := now.Add(-10 * 24 * time.Hour)
	must(t, s.AddTraffic([]Traffic{{Minute: old, App: "A", Rx: 1}, {Minute: now, App: "A", Rx: 1}}))
	must(t, s.AddEvent(Event{Time: old, Kind: "x"}))
	must(t, s.SetDeviceName("aa", "Телефон"))

	plan, err := s.PlanClean([]string{"traffic"}, 7, now)
	must(t, err)
	if plan.Rows != 1 || len(plan.Items) != 1 || plan.Items[0].Total != 2 || plan.Bytes <= 0 {
		t.Errorf("план: %+v", plan)
	}
	if info, _ := s.Info(); info.Tables[0].Rows == 0 && info.Tables[0].Name == "traffic" {
		t.Error("план не должен ничего удалять")
	}

	res, err := s.Clean([]string{"traffic"}, 7, true, now)
	must(t, err)
	if res.Rows != 1 || !res.Vacuumed || res.SizeAfter == 0 {
		t.Errorf("очистка: %+v", res)
	}
	rows, _ := s.TrafficRows(now, Ranges["week"])
	if len(rows) != 1 {
		t.Errorf("свежий трафик должен остаться: %+v", rows)
	}
	if ev, _, _ := s.Events(10); len(ev) != 1 {
		t.Errorf("уведомления не выбраны и должны остаться: %+v", ev)
	}

	// days = 0: все записи выбранного типа.
	res, err = s.Clean([]string{"traffic", "events"}, 0, false, now)
	must(t, err)
	if res.Rows != 2 {
		t.Errorf("удалить всё: %+v", res)
	}
	if names, _ := s.DeviceNames(); names["aa"] != "Телефон" {
		t.Errorf("имена устройств владельца не трогаем: %v", names)
	}
}

func TestCleanRejectsUnknownTables(t *testing.T) {
	s := open(t)
	for _, tables := range [][]string{nil, {"names"}, {"sqlite_schema"}, {`traffic"; DROP TABLE names; --`}} {
		if _, err := s.Clean(tables, 0, false, now); !errors.Is(err, ErrBadKind) {
			t.Errorf("%q: ошибка %v, нужна ErrBadKind", tables, err)
		}
	}
}
