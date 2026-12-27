package collector

import (
	"net/netip"
	"testing"
	"time"
)

func ownerCapture(t *testing.T) *capture {
	t.Helper()
	c := newCapture(nil, nil)
	c.local = map[netip.Addr]bool{netip.MustParseAddr("192.168.1.10"): true}
	c.localAt = time.Now()
	return c
}

func conn(app, proto, lport, raddr, rport string) Connection {
	return Connection{App: app, Proto: proto, LocalAddr: "192.168.1.10", LocalPort: lport, RemoteAddr: raddr, RemotePort: rport}
}

func TestAppPacketsKnowTheirApp(t *testing.T) {
	c := ownerCapture(t)
	c.handle("en0", buildTCP(t, "192.168.1.10", "192.0.2.1", 50000, 443, true, false, nil))
	c.handle("en0", buildTCP(t, "192.0.2.1", "192.168.1.10", 443, 50000, true, true, nil))
	c.handle("en0", buildTCP(t, "192.168.1.10", "192.0.2.2", 50001, 80, true, false, nil))
	c.handle("en0", buildTCP(t, "192.168.1.10", "192.0.2.3", 50002, 80, true, false, nil))
	now := time.Now()
	c.noteOwners(now, []Connection{conn("claude", "tcp4", "50000", "192.0.2.1", "443"), conn("Claude", "tcp4", "50001", "192.0.2.2", "80")})
	c.noteOwners(now.Add(time.Second), nil) // соединения закрылись, подпись остаётся

	r := c.appPackets("claude") // имена отличаются только регистром: это разные программы
	if len(r.Packets) != 2 || len(r.Conns) != 1 || r.Conns[0].RemoteAddr != "192.0.2.1" || r.Conns[0].SeenIn != 1 || r.Conns[0].SeenOut != 1 {
		t.Fatalf("неверные пакеты: %+v", r)
	}
	if r.Unknown != 1 {
		t.Fatalf("пакетов без программы %d, ждали 1", r.Unknown)
	}
	if r := c.appPackets(""); len(r.Packets) != 0 {
		t.Fatal("пустое имя не должно отдавать пакеты")
	}
}

func TestAppPacketsPortReused(t *testing.T) {
	c := ownerCapture(t)
	c.handle("en0", buildTCP(t, "192.168.1.10", "192.0.2.1", 50000, 443, true, false, nil))
	for _, f := range c.flows {
		f.pkts[0].Time = time.Now().Add(-time.Minute)
	}
	c.noteOwners(time.Now().Add(-30*time.Second), []Connection{conn("A", "tcp4", "50000", "192.0.2.1", "443")})
	c.noteOwners(time.Now(), []Connection{conn("B", "tcp4", "50000", "192.0.2.1", "443")})
	if r := c.appPackets("B"); len(r.Packets) != 0 || len(r.Conns) != 1 {
		t.Fatalf("программе B достались чужие пакеты: %+v", r)
	}
}

func TestAppPacketsSharedAndWildcardSockets(t *testing.T) {
	c := ownerCapture(t)
	c.handle("en0", buildTCP(t, "192.168.1.10", "192.0.2.1", 50000, 443, true, false, nil))
	c.handle("en0", buildTCP(t, "192.0.2.9", "192.168.1.10", 40000, 8080, true, false, nil))
	shared := conn("A", "tcp4", "50000", "192.0.2.1", "443")
	other := shared
	other.App = "B"
	listen := Connection{App: "Server", Proto: "tcp4", LocalAddr: "*", LocalPort: "8080", RemoteAddr: "*", RemotePort: "*"}
	c.noteOwners(time.Now(), []Connection{shared, other, listen})
	if a, b := c.appPackets("A"), c.appPackets("B"); len(a.Packets)+len(b.Packets) != 0 {
		t.Fatal("чей пакет, неизвестно, а он достался одной из программ")
	}
	if r := c.appPackets("Server"); len(r.Packets) != 1 || r.Packets[0].Dir != "in" {
		t.Fatalf("пакет на открытый порт не найден: %+v", r)
	}
}
