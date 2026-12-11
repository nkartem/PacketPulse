package collector

import (
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

func TestQualityMeter(t *testing.T) {
	q := newQualityMeter()
	q.add(t0, "router", 4*time.Millisecond, true)
	q.add(t0.Add(3*time.Second), "router", 8*time.Millisecond, true)
	q.add(t0.Add(6*time.Second), "router", 0, false)
	rows := q.take()
	if len(rows) != 1 || rows[0] != (store.Quality{Minute: t0, Target: "router", Sent: 3, Lost: 1, SumMs: 12, MaxMs: 8}) {
		t.Errorf("%+v", rows)
	}
	if len(q.take()) != 0 {
		t.Error("второй раз те же данные отдавать нельзя")
	}
}

func TestVerdict(t *testing.T) {
	ms := func(v float64) *float64 { return &v }
	ping := func(lost int, avg float64) store.Ping { return store.Ping{Sent: 100, Lost: lost, AvgMs: ms(avg)} }
	silent := store.Ping{Sent: 100, Lost: 100}
	cases := []struct {
		name             string
		router, internet store.Ping
		want             string
	}{
		{"нет данных", store.Ping{}, store.Ping{}, "wait"},
		{"всё хорошо", ping(0, 3), ping(0, 20), "good"},
		{"единичная потеря", ping(1, 3), ping(1, 20), "good"},
		{"теряет Wi-Fi", ping(20, 5), ping(22, 30), "wifi"},
		{"медленный Wi-Fi", ping(0, 120), ping(0, 150), "wifi"},
		{"теряет провайдер", ping(0, 3), ping(15, 30), "provider"},
		{"далёкий интернет", ping(0, 3), ping(0, 300), "provider"},
		{"интернета нет", ping(0, 3), silent, "provider"},
		{"нет ничего", silent, silent, "down"},
		{"роутер не отвечает на ping, интернет в порядке", silent, ping(0, 20), "good"},
		{"роутер не отвечает на ping, интернет плохой", silent, ping(30, 20), "unknown"},
	}
	for _, c := range cases {
		if got := Verdict(c.router, c.internet); got.Level != c.want || got.Text == "" {
			t.Errorf("%s: %q, нужно %q", c.name, got.Level, c.want)
		}
	}
}
