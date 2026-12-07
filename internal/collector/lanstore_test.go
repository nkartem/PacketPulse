package collector

import (
	"net/netip"
	"testing"
)

func TestScanTargets(t *testing.T) {
	cases := []struct {
		self, net string
		n         int
	}{
		{"192.168.4.57/22", "192.168.4.0/22", 1021}, // 1024 - сеть - broadcast - сам Mac
		{"192.168.1.10/24", "192.168.1.0/24", 253},
		{"10.4.5.6/16", "10.4.5.0/24", 253}, // большую сеть урезаем до /24
	}
	for _, c := range cases {
		p, targets := scanTargets(netip.MustParsePrefix(c.self))
		if p.String() != c.net || len(targets) != c.n {
			t.Errorf("%s: got %s/%d, want %s/%d", c.self, p, len(targets), c.net, c.n)
		}
		for _, a := range targets {
			if a == netip.MustParsePrefix(c.self).Addr() {
				t.Errorf("%s: Mac itself in targets", c.self)
			}
		}
	}
}

func TestNoteDeviceKeepsMAC(t *testing.T) {
	noteDevice("192.168.50.7", "AA:BB:CC:00:11:22", "en0", "", "arp")
	noteDevice("192.168.50.7", "", "en0", "iPhone", "mdns")
	devs := mergeLAN(nil, map[string]bool{}, netip.MustParsePrefix("192.168.50.0/24"), "")
	if len(devs) != 1 || devs[0].MAC != "aa:bb:cc:00:11:22" || devs[0].Name != "iPhone" || !devs[0].Online {
		t.Fatalf("unexpected %+v", devs)
	}
}
