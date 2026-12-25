package collector

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func tcpTo(app, addr string, port, lport int) Connection {
	return Connection{PID: 1 << 30, App: app, Proto: "tcp4", LocalAddr: "192.168.0.2", LocalPort: fmt.Sprint(lport),
		RemoteAddr: addr, RemotePort: fmt.Sprint(port)}
}

func TestRiskyPortIsReportedOnce(t *testing.T) {
	w := newSuspectWatch()
	conns := []Connection{tcpTo("Evil", "203.0.113.5", 23, 1), tcpTo("Files", "192.168.0.9", 445, 2), tcpTo("Web", "203.0.113.6", 443, 3)}
	ev := w.observe(t0, conns)
	if len(ev) != 1 || ev[0].Kind != "suspicious" || !strings.Contains(ev[0].Text, "Evil → 203.0.113.5:23") {
		t.Fatalf("%+v", ev)
	}
	conns = append(conns, tcpTo("Evil", "203.0.113.7", 23, 4))
	if ev := w.observe(t0.Add(time.Hour), conns); len(ev) != 0 {
		t.Errorf("повтор в тот же день: %+v", ev)
	}
	if ev := w.observe(t0.Add(25*time.Hour), []Connection{tcpTo("Evil", "203.0.113.7", 23, 5)}); len(ev) != 1 {
		t.Errorf("на следующий день: %+v", ev)
	}
}

func TestScans(t *testing.T) {
	many := func(n int, f func(i int) Connection) (res []Connection) {
		for i := range n {
			res = append(res, f(i))
		}
		return
	}
	own := func(i int) Connection {
		c := tcpTo("packetpulse", "192.168.0.9", 1000+i, i)
		c.PID = os.Getpid()
		return c
	}
	udp := func(i int) Connection {
		c := tcpTo("Torrent", fmt.Sprintf("203.0.113.%d", i), 6881, i)
		c.Proto = "udp4"
		return c
	}
	cases := []struct {
		name  string
		conns []Connection
		want  string
	}{
		{"порты одного адреса", many(50, func(i int) Connection { return tcpTo("nmap", "192.168.0.9", 1000+i, i) }), "Похоже на перебор портов"},
		{"адреса на одном порту", many(50, func(i int) Connection { return tcpTo("worm", fmt.Sprintf("203.0.113.%d", i), 22, i) }), "Похоже на перебор адресов"},
		{"локальная сеть, порт 80", many(50, func(i int) Connection { return tcpTo("worm", fmt.Sprintf("192.168.0.%d", i+10), 80, i) }), "Похоже на перебор адресов"},
		{"браузер открывает сайты", many(100, func(i int) Connection { return tcpTo("Safari", fmt.Sprintf("203.0.113.%d", i), 443, i) }), ""},
		{"много соединений с одним сервером", many(100, func(i int) Connection { return tcpTo("App", "203.0.113.1", 8443, i) }), ""},
		{"сам агент", many(50, own), ""},
		{"UDP", many(50, udp), ""},
	}
	for _, c := range cases {
		w := newSuspectWatch()
		w.observe(t0, nil)
		ev := w.observe(t0.Add(time.Second), c.conns)
		if c.want == "" && len(ev) != 0 || c.want != "" && (len(ev) != 1 || ev[0].Title != c.want) {
			t.Errorf("%s: %+v", c.name, ev)
		}
		if ev := w.observe(t0.Add(2*time.Second), c.conns); len(ev) != 0 {
			t.Errorf("%s: повтор: %+v", c.name, ev)
		}
		w = newSuspectWatch()
		if ev := w.observe(t0, c.conns); len(ev) != 0 {
			t.Errorf("%s: открыто до запуска агента: %+v", c.name, ev)
		}
	}

	// то же число портов, но за полчаса
	w := newSuspectWatch()
	w.observe(t0, nil)
	for i := range 60 {
		if ev := w.observe(t0.Add(time.Duration(i)*30*time.Second), []Connection{tcpTo("Slow", "203.0.113.1", 1000+i, i)}); len(ev) != 0 {
			t.Fatalf("медленные соединения: %+v", ev)
		}
	}
}

// Другая копия PacketPulse узнаётся по коду, а не по имени.
func TestScanByAgentCopy(t *testing.T) {
	const copyPID = 4242
	defer func(f func(int) bool) { sameAgent = f }(sameAgent)
	sameAgent = func(pid int) bool { return pid == copyPID }
	scan := func(pid int, addr string, from int) (res []Connection) {
		for i := range 25 {
			c := tcpTo("pp", addr, from+i, from+i)
			c.PID, c.path = pid, "/opt/pp"
			res = append(res, c)
		}
		return
	}
	w := newSuspectWatch()
	w.observe(t0, nil)
	own := w.observe(t0.Add(time.Second), scan(copyPID, "192.168.0.9", 1000))
	if len(own) != 1 || own[0].Kind != ownKind || !own[0].Read || loud(own[0], "", NotifyAll) || own[0].Details.Copy != copySame {
		t.Fatalf("копия агента: %+v", own)
	}
	// Чужая программа с тем же именем и тем же адресом сразу после копии.
	ev := w.observe(t0.Add(2*time.Second), scan(77, "192.168.0.9", 2000))
	if len(ev) != 1 || ev[0].Kind != suspectKind || ev[0].Read {
		t.Fatalf("чужая программа: %+v", ev)
	}
	d := ev[0].Details
	if d.App != "pp" || d.PIDs[0] != 77 || d.Path != "/opt/pp" || d.Addr != "192.168.0.9" || d.Copy != "" || !d.From.Equal(t0.Add(2*time.Second)) ||
		len(d.Ports) != portsPerMin || d.Ports[0] != "2000" || d.Ports[19] != "2019" {
		t.Errorf("подробности: %+v", d)
	}
	// Агент проверяет только домашнюю сеть: перебор в интернете это тревога.
	if ev := w.observe(t0.Add(3*time.Second), scan(copyPID, "203.0.113.5", 3000)); len(ev) != 1 || ev[0].Kind != suspectKind {
		t.Errorf("интернет: %+v", ev)
	}
}

func TestRouterSpoofing(t *testing.T) {
	lan := func(routerMAC string) LANInfo {
		return LANInfo{Devices: []Device{{IP: "192.168.0.1", MAC: routerMAC, IsRouter: true},
			{IP: "192.168.0.2", MAC: "me", IsSelf: true}, {IP: "192.168.0.7", MAC: "bad"}}}
	}
	var w routerWatch
	step := 0
	check := func(l LANInfo, want bool, what string) {
		t.Helper()
		step++
		if e := w.check(t0.Add(time.Duration(step)*time.Minute), l); (e != nil) != want {
			t.Errorf("%s: %+v", what, e)
		}
	}
	check(lan("r1"), false, "первый взгляд")
	check(LANInfo{}, false, "сети нет")
	check(lan("bad"), true, "роутер отвечает с MAC соседа")
	check(lan("bad"), false, "без повторов")
	check(lan("r1"), false, "всё вернулось")
	check(lan("r2"), false, "другая сеть с тем же адресом роутера")
	check(lan("bad"), true, "подмена в новой сети")
}
