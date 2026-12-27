//go:build darwin

package collector

import (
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

func TestNettopQuoteInName(t *testing.T) {
	rows, err := parseNettop([]byte(",packets_in,bytes_in,packets_out,bytes_out,\nMy \"App\".12,1,2,3,4,\nOther.13,1,2,3,4,\n"))
	if err != nil || len(rows) != 2 || rows[0].PID != 12 {
		t.Fatalf("%+v %v", rows, err)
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
