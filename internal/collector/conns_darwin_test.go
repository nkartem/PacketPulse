//go:build darwin

package collector

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// Между полными замерами карту подставляем сами: знакомому соединению прежнюю,
// новому по адресу.
func TestIfaceMemo(t *testing.T) {
	var m ifaceMemo
	now := time.Now()
	if !m.stale(now) {
		t.Fatal("первый замер должен быть полным")
	}
	known := Connection{PID: 1, Proto: "udp4", LocalAddr: "*", LocalPort: "5353", RemoteAddr: "*", RemotePort: "*", Interface: "lo0"}
	m.learn(now, []Connection{known}, map[netip.Addr]string{netip.MustParseAddr("192.0.2.5"): "en0", netip.MustParseAddr("2001:db8::5"): "utun3"})
	if m.stale(now.Add(ifaceEvery-1)) || !m.stale(now.Add(ifaceEvery)) {
		t.Fatal("срок полного замера")
	}
	known.Interface = ""
	conns := []Connection{known,
		{LocalAddr: "192.0.2.5", RemoteAddr: "198.51.100.1"},
		{LocalAddr: "2001:db8::5", RemoteAddr: "2001:db8:1::1"},
		{LocalAddr: "192.0.2.5", RemoteAddr: "192.0.2.5"},
		{LocalAddr: "127.0.0.1", RemoteAddr: "*"},
		{LocalAddr: "fe80::1%en7", RemoteAddr: "fe80::2%en7"},
		{LocalAddr: "*", RemoteAddr: "*"}}
	m.fill(conns)
	for i, want := range []string{"lo0", "en0", "utun3", "lo0", "lo0", "en7", ""} {
		if conns[i].Interface != want {
			t.Errorf("%s -> %s: %q, нужно %q", conns[i].LocalAddr, conns[i].RemoteAddr, conns[i].Interface, want)
		}
	}
}

// Кавычки и запятые в имени программы не должны спрятать ни её, ни соседей.
func TestNettopOddNames(t *testing.T) {
	names := []string{`"evil`, `My "App"`, `a,b`, `"x,1`, "Other"}
	raw, conns := ",packets_in,bytes_in,packets_out,bytes_out,\n", ",state,bytes_in,bytes_out,\n"
	for i, n := range names {
		raw += fmt.Sprintf("%s.%d,1,2,3,4,\n", n, i+10)
		conns += fmt.Sprintf("%s.%d,,5,6,\ntcp4 192.0.2.5:1<->198.51.100.1:443,Established,5,6,\n", n, i+10)
	}
	rows, err := parseNettop([]byte(raw))
	if err != nil || len(rows) != len(names) {
		t.Fatalf("%+v %v", rows, err)
	}
	cs, err := parseNettopConns([]byte(conns))
	if err != nil || len(cs) != len(names) {
		t.Fatalf("%+v %v", cs, err)
	}
	for i, n := range names {
		if r := rows[i]; r.Name != n || r.PID != i+10 || r.PacketsIn != 1 || r.BytesOut != 4 {
			t.Errorf("%q: %+v", n, r)
		}
		if c := cs[i]; c.Process != n || c.PID != i+10 || c.State != "Established" || c.BytesOut != 6 {
			t.Errorf("%q: %+v", n, c)
		}
	}
}

// Поддельные адреса из сети не должны занять всю память.
func TestDeviceLimit(t *testing.T) {
	resetLAN()
	defer resetLAN()
	a := netip.MustParseAddr("10.0.0.1")
	for range devMax + 10 {
		noteDevice(a.String(), "", "en0", "", "capture")
		a = a.Next()
	}
	if n := len(lanMem.devs); n != devMax {
		t.Fatalf("устройств в памяти: %d", n)
	}
}
