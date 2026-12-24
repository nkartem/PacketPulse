//go:build darwin

package collector

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func buildTCP(t *testing.T, src, dst string, sport, dport int, syn, ack bool, payload []byte) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst)}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), SYN: syn, ACK: ack, Seq: 100, Window: 65535}
	tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	p := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	p.Metadata().Timestamp = time.Now()
	p.Metadata().Length = len(buf.Bytes())
	return p
}

// clientHello собирает минимальный TLS Client Hello с SNI.
func clientHello(host string) []byte {
	sni := []byte{0, 0} // тип расширения server_name
	name := []byte(host)
	ext := append([]byte{0, byte(len(name) + 5), 0, byte(len(name) + 3), 0, 0, byte(len(name))}, name...)
	sni = append(sni, ext...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = append(body, 0, 2, 0x13, 0x01)    // cipher suites
	body = append(body, 1, 0)                // compression
	body = append(body, 0, byte(len(sni)))
	body = append(body, sni...)
	hs := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func TestCaptureFlowAndTLS(t *testing.T) {
	c := newCapture(nil, nil)
	c.local = map[netip.Addr]bool{netip.MustParseAddr("192.168.1.10"): true}
	c.localAt = time.Now()

	c.handle("en0", buildTCP(t, "192.168.1.10", "1.2.3.4", 50000, 443, true, false, nil))
	c.handle("en0", buildTCP(t, "1.2.3.4", "192.168.1.10", 443, 50000, true, true, nil))
	c.handle("en0", buildTCP(t, "192.168.1.10", "1.2.3.4", 50000, 443, false, true, clientHello("api.example.com")))

	k := flowKey{"tcp", netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("1.2.3.4"), 50000, 443}
	f := c.flows[k]
	if f == nil || len(f.pkts) != 3 || f.seenIn != 1 || f.seen != 2 {
		t.Fatalf("неверный поток: %+v", f)
	}
	if f.pkts[0].Summary != "Просьба открыть соединение (SYN)" || f.pkts[1].Dir != "in" {
		t.Fatalf("неверное описание: %q %q", f.pkts[0].Summary, f.pkts[1].Dir)
	}
	if !strings.Contains(f.pkts[2].Summary, "api.example.com") {
		t.Fatalf("не найден SNI: %q", f.pkts[2].Summary)
	}
}

func TestCaptureSeesHTTPAttacks(t *testing.T) {
	c := newCapture(nil, nil)
	c.local = map[netip.Addr]bool{netip.MustParseAddr("192.168.1.10"): true}
	c.localAt = time.Now()
	bad := []byte("GET /item?id=1'+or+'1'='1&key=hunter2 HTTP/1.1\r\nHost: shop.example\r\n\r\n")
	c.handle("en0", buildTCP(t, "192.168.1.66", "192.168.1.10", 50000, 80, false, true, bad))
	c.handle("en0", buildTCP(t, "192.168.1.10", "1.2.3.4", 50000, 80, false, true, bad))
	c.handle("en0", buildTCP(t, "192.168.1.10", "1.2.3.4", 50000, 80, false, true, []byte("GET /item?id=1 HTTP/1.1\r\n\r\n")))
	if len(c.attacks.list) != 2 || c.attacks.list[0].out || c.attacks.list[0].remote != "192.168.1.66" || !c.attacks.list[1].out || c.attacks.list[1].path != "/item" || c.attacks.list[1].host != "shop.example" {
		t.Fatalf("%+v", c.attacks)
	}
	c.handle("en0", buildTCP(t, "192.168.1.66", "192.168.1.10", 50000, 80, false, true, bad))
	if len(c.attacks.list) != 2 {
		t.Errorf("повтор в очереди: %d", len(c.attacks.list))
	}
}
