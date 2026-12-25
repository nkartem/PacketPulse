package collector

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

func TestLoud(t *testing.T) {
	const tr, bl = store.MarkTrusted, store.MarkBlocked
	for _, c := range []struct {
		e              store.Event
		mark           string
		all, onlyAlien bool
	}{
		{store.Event{Kind: "device"}, "", true, true},
		{store.Event{Kind: "device"}, tr, false, false},
		{store.Event{Kind: "port"}, "", true, true},
		{store.Event{Kind: "port"}, tr, false, false},
		{store.Event{Kind: "port", Danger: true}, tr, true, true},
		{store.Event{Kind: "vuln"}, tr, true, true},
		{store.Event{Kind: suspectKind}, tr, true, true},
		{store.Event{Kind: "blocked"}, bl, true, true},
		{store.Event{Kind: "port"}, bl, true, true},
		{store.Event{Kind: "camera"}, "", true, false},
		{store.Event{Kind: "offline"}, "", true, false},
		{store.Event{Kind: "upload"}, "", true, true},
		{store.Event{Kind: "digest"}, "", true, true},
		{store.Event{Kind: "portclosed", Read: true}, bl, false, false},
	} {
		if a, u := loud(c.e, c.mark, NotifyAll), loud(c.e, c.mark, NotifyUnknown); a != c.all || u != c.onlyAlien {
			t.Errorf("%s, пометка %q: %v %v", c.e.Kind, c.mark, a, u)
		}
	}
}

func TestBlockedDeviceIsReportedWhenItReturns(t *testing.T) {
	bad := Device{IP: "192.168.1.9", MAC: "02:00:00:00:00:09", Mark: store.MarkBlocked, Online: true}
	ok := Device{IP: "192.168.1.8", MAC: "02:00:00:00:00:08", Mark: store.MarkTrusted, Online: true}
	var w blockedWatch
	check := func(after time.Duration, online bool, want int) {
		t.Helper()
		bad.Online = online
		if ev := w.check(t0.Add(after), LANInfo{Devices: []Device{bad, ok}}); len(ev) != want {
			t.Errorf("через %v: %+v", after, ev)
		}
	}
	check(0, true, 1)
	check(time.Minute, true, 0)
	check(5*time.Minute, false, 0)
	check(10*time.Minute, true, 0) // отлучилось ненадолго
	check(2*time.Hour, true, 1)

	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.AddEvent(store.Event{Time: t0, Kind: "blocked", MAC: bad.MAC})
	w = newBlockedWatch(st, t0.Add(time.Minute)) // агент перезапустили
	check(2*time.Minute, true, 0)
}

func TestClosedPortGoesOnlyToLog(t *testing.T) {
	r := DevCheck{PortLog: []PortDiff{{At: t0, Changes: []PortChange{{Port: 23, Name: "Telnet", Kind: portClosed}}}}, Ports: &PortScan{At: t0}}
	e := closedEvent(Device{IP: "192.168.1.5", MAC: "aa"}, &r)
	if e == nil || !e.Read || e.MAC != "aa" || e.Text != "192.168.1.5 · TCP 23 · Telnet" {
		t.Errorf("%+v", e)
	}
	if portEvent(Device{}, &r) != nil {
		t.Error("открывшихся портов нет")
	}
}

func TestSpeedTestIsNotUnusualUpload(t *testing.T) {
	exe, _ := os.Executable()
	self := filepath.Base(exe)
	rows := func() []upload {
		return []upload{{app: self, pid: os.Getpid()}, {app: self, pid: 1 << 30}, {app: "Safari", pid: 7}}
	}
	c := New(time.Minute)
	if n := len(c.withoutSpeedTest(rows(), t0)); n != 3 {
		t.Errorf("теста не было: %d", n)
	}
	c.speed.ended = t0
	// Чужая программа с именем агента остаётся в счёте.
	if got := c.withoutSpeedTest(rows(), t0.Add(time.Minute)); len(got) != 2 || got[0].pid != 1<<30 {
		t.Errorf("%+v", got)
	}
}

func TestRuleTextsAreTranslated(t *testing.T) {
	dict, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Нежелательное устройство в сети", "На устройстве закрылся порт", "Mac подключился к другой сети", "Роутер:",
		ErrSpeedBusy.Error(), errSpeedNet.Error(), errSpeedLimit.Error(), errSpeedAnswer.Error()} {
		if !strings.Contains(string(dict), "\n  "+strconv.Quote(s)+": ") {
			t.Errorf("нет перевода: %q", s)
		}
	}
}
