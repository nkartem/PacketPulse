//go:build darwin

package collector

import (
	"crypto/tls"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const myIP = "192.168.1.10"

func testCapture() *capture {
	c := newCapture(nil, nil)
	c.links["en0"] = layers.LinkTypeEthernet
	c.local = map[netip.Addr]bool{netip.MustParseAddr(myIP): true}
	c.localAt = time.Now().Add(time.Hour)
	return c
}

// segment собирает TCP-пакет от Mac к серверу.
func segment(t *testing.T, seq uint32, syn bool, payload []byte) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(myIP), DstIP: net.ParseIP("1.2.3.4")}
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 443, SYN: syn, ACK: !syn, Seq: seq, Window: 65535}
	tcp.SetNetworkLayerForChecksum(ip)
	return packet(t, ip, tcp, gopacket.Payload(payload))
}

func packet(t *testing.T, l ...gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, append([]gopacket.SerializableLayer{eth}, l...)...); err != nil {
		t.Fatal(err)
	}
	p := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	p.Metadata().Timestamp = time.Now()
	p.Metadata().Length = len(buf.Bytes())
	return p
}

// realHello возвращает настоящий Client Hello, какой отправляет crypto/tls.
func realHello(t *testing.T, host string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() { tls.Client(a, &tls.Config{ServerName: host}).Handshake(); a.Close() }()
	buf := make([]byte, 8192)
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func site(c *capture) (string, string) {
	return c.siteName("tcp4", myIP, "50000", "1.2.3.4", "443")
}

func TestSiteFromRealClientHello(t *testing.T) {
	c := testCapture()
	c.handle("en0", segment(t, 1, false, realHello(t, "www.example.com")))
	if name, src := site(c); name != "www.example.com" || src != "sni" {
		t.Errorf("%q %q", name, src)
	}
}

// Браузеры шлют Client Hello длиннее одного пакета, имя может быть в любом куске.
func TestSiteFromSplitClientHello(t *testing.T) {
	hello := realHello(t, "www.example.com")
	for cut := 1; cut < len(hello); cut += 37 {
		c := testCapture()
		c.handle("en0", segment(t, 1, true, nil))
		c.handle("en0", segment(t, 2, false, hello[:cut]))
		c.handle("en0", segment(t, 2, false, hello[:cut])) // повторная отправка
		c.handle("en0", segment(t, 2+uint32(cut), false, hello[cut:]))
		if name, _ := site(c); name != "www.example.com" {
			t.Fatalf("разрез на байте %d из %d: %q", cut, len(hello), name)
		}
		if len(c.hellos) != 0 {
			t.Fatal("буфер должен освобождаться")
		}
	}
}

func TestSiteFromDNSAnswer(t *testing.T) {
	c := testCapture()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.168.1.1"), DstIP: net.ParseIP(myIP)}
	udp := &layers.UDP{SrcPort: 53, DstPort: 40000}
	udp.SetNetworkLayerForChecksum(ip)
	dns := &layers.DNS{QR: true, Questions: []layers.DNSQuestion{{Name: []byte("shop.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("shop.example"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, CNAME: []byte("edge-77.cdn.example")},
			{Name: []byte("edge-77.cdn.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: net.ParseIP("1.2.3.4").To4()}}}
	c.handle("en0", packet(t, ip, udp, dns))
	if name, src := site(c); name != "shop.example" || src != "dns" {
		t.Fatalf("нужно имя, которое запрашивали, а не имя CDN: %q %q", name, src)
	}
	c.handle("en0", segment(t, 1, false, realHello(t, "other.example")))
	if name, src := site(c); name != "other.example" || src != "sni" {
		t.Errorf("имя из самого соединения точнее DNS: %q %q", name, src)
	}
}

func TestShortFlowsAreHandedOverOnce(t *testing.T) {
	c := testCapture()
	c.handle("en0", segment(t, 1, true, nil))
	c.handle("en0", segment(t, 2, false, realHello(t, "www.example.com")))
	if got := c.takeFinished(time.Now()); len(got) != 0 {
		t.Fatalf("соединение ещё живо: %+v", got)
	}
	got := c.takeFinished(time.Now().Add(time.Minute))
	if len(got) != 1 || got[0].Site != "www.example.com" || got[0].Proto != "tcp4" || got[0].LocalPort != "50000" || got[0].RemoteAddr != "1.2.3.4" || got[0].Tx == 0 {
		t.Fatalf("%+v", got)
	}
	if got := c.takeFinished(time.Now().Add(time.Minute)); len(got) != 0 {
		t.Errorf("повтор: %+v", got)
	}
}
