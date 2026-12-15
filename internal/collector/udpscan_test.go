package collector

import (
	"encoding/asn1"
	"net"
	"slices"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func udpServer(t *testing.T, handle func(c *net.UDPConn, from *net.UDPAddr)) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			_, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			handle(c, from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// Открытый, закрытый и молчащий порты нельзя путать друг с другом.
func TestUDPStates(t *testing.T) {
	upnp := udpServer(t, func(c *net.UDPConn, from *net.UDPAddr) {
		c.WriteToUDP([]byte("HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.1 MiniUPnPd/2.1\r\n\r\n"), from)
	})
	silent := udpServer(t, func(*net.UDPConn, *net.UDPAddr) {})
	otherPort := udpServer(t, func(_ *net.UDPConn, from *net.UDPAddr) { // так отвечает TFTP
		c, err := net.DialUDP("udp4", nil, from)
		if err == nil {
			c.Write([]byte("\x00\x05\x00\x01not found\x00"))
			c.Close()
		}
	})
	gone, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	closed := gone.LocalAddr().(*net.UDPAddr).Port
	gone.Close()

	var done atomic.Int64
	q := []byte{1}
	open, sum := scanUDP(t.Context(), "127.0.0.1", []udpService{
		{port: upnp, query: q, banner: headerBanner}, {port: silent, query: q}, {port: otherPort, query: q, anyPort: true}, {port: closed, query: q},
	}, &done)
	if len(open) != 2 || open[0].Port != upnp || open[1].Port != otherPort || open[0].Proto != "udp" {
		t.Fatalf("открыты: %+v", open)
	}
	if len(open[0].Products) != 1 || open[0].Products[0].Version != "2.1" {
		t.Errorf("программа: %+v", open[0])
	}
	if sum.Closed != 1 || !slices.Equal(sum.Silent, []int{silent}) || sum.Checked != 4 || done.Load() != 4 {
		t.Errorf("итог: %+v", sum)
	}
}

func TestUDPQueriesAreWellFormed(t *testing.T) {
	seen := map[int]bool{}
	for _, s := range udpServices {
		if seen[s.port] || len(s.query) == 0 {
			t.Errorf("порт %d: повтор или пустой запрос", s.port)
		}
		seen[s.port] = true
	}
	for _, q := range [][]byte{udpServices[0].query, dnsQuery("_services._dns-sd._udp.local.", dnsmessage.TypePTR, dnsmessage.ClassINET)} {
		var m dnsmessage.Message
		if err := m.Unpack(q); err != nil || len(m.Questions) != 1 {
			t.Errorf("DNS: %v", err)
		}
	}
	var v asn1.RawValue
	if rest, err := asn1.Unmarshal(snmpDiscovery, &v); err != nil || len(rest) != 0 {
		t.Errorf("SNMP: %v", err)
	}
	if n := len(netbiosQuery()); n != 50 {
		t.Errorf("NetBIOS: %d байт, нужно 50", n)
	}
	if q := ikeProbe(); len(q) != int(q[27]) {
		t.Errorf("IKE: %d байт, в заголовке %d", len(q), q[27])
	}
	if n := len(quicProbe()); n != 1200 {
		t.Errorf("QUIC: %d байт", n)
	}
}
