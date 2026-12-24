package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Адреса только из документационных диапазонов (RFC 5737, RFC 3849).
var (
	macA   = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a}
	macB   = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0b}
	ipA    = net.IP{192, 0, 2, 10}
	ipB    = net.IP{198, 51, 100, 20}
	ip6A   = net.ParseIP("2001:db8::a")
	ip6B   = net.ParseIP("2001:db8::b")
	baseTS = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
)

func build(t testing.TB, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func eth(t layers.EthernetType) *layers.Ethernet {
	return &layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: t}
}

func ip4(p layers.IPProtocol) *layers.IPv4 {
	return &layers.IPv4{Version: 4, TTL: 64, Protocol: p, SrcIP: ipA, DstIP: ipB, Flags: layers.IPv4DontFragment}
}

func tcpPkt(t testing.TB, sp, dp uint16, seq uint32, syn, ack bool, payload []byte) []byte {
	tc := &layers.TCP{SrcPort: layers.TCPPort(sp), DstPort: layers.TCPPort(dp), Seq: seq, Ack: 1, SYN: syn, ACK: ack, Window: 65535}
	ip := ip4(layers.IPProtocolTCP)
	if sp == 443 || sp == 80 {
		ip.SrcIP, ip.DstIP = ipB, ipA
	}
	tc.SetNetworkLayerForChecksum(ip)
	if syn {
		tc.Options = []layers.TCPOption{{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}}, {OptionType: layers.TCPOptionKindNop}, {OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{6}}}
	}
	return build(t, eth(layers.EthernetTypeIPv4), ip, tc, gopacket.Payload(payload))
}

func udpPkt(t testing.TB, sp, dp uint16, payload []byte) []byte {
	u := &layers.UDP{SrcPort: layers.UDPPort(sp), DstPort: layers.UDPPort(dp)}
	ip := ip4(layers.IPProtocolUDP)
	if sp < dp {
		ip.SrcIP, ip.DstIP = ipB, ipA // ответ сервера
	}
	u.SetNetworkLayerForChecksum(ip)
	return build(t, eth(layers.EthernetTypeIPv4), ip, u, gopacket.Payload(payload))
}

// clientHello собирает минимальный TLS Client Hello с SNI и ALPN.
func clientHello(sni string) []byte {
	var ext bytes.Buffer
	name := []byte(sni)
	sn := []byte{0, 0}
	binary.BigEndian.PutUint16(sn, uint16(len(name)+3))
	sn = append(sn, 0, byte(len(name)>>8), byte(len(name)))
	sn = append(sn, name...)
	writeExt := func(typ uint16, data []byte) {
		binary.Write(&ext, binary.BigEndian, typ)
		binary.Write(&ext, binary.BigEndian, uint16(len(data)))
		ext.Write(data)
	}
	writeExt(0, sn)
	writeExt(16, []byte{0, 3, 2, 'h', '2'})
	writeExt(43, []byte{4, 0x03, 0x04, 0x03, 0x03})
	var body bytes.Buffer
	body.Write([]byte{3, 3})
	body.Write(make([]byte, 32))
	body.WriteByte(0)                          // session id
	body.Write([]byte{0, 4, 0x13, 1, 0x13, 2}) // 2 шифра
	body.Write([]byte{1, 0})                   // сжатие
	binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())
	hs := []byte{1, byte(body.Len() >> 16), byte(body.Len() >> 8), byte(body.Len())}
	hs = append(hs, body.Bytes()...)
	rec := []byte{22, 3, 1, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func dnsPkt(t testing.TB, resp bool) []byte {
	d := &layers.DNS{ID: 0x1234, QR: resp, RD: true, RA: resp, Questions: []layers.DNSQuestion{{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	if resp {
		d.Answers = []layers.DNSResourceRecord{{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 300, IP: net.IP{203, 0, 113, 5}}}
	}
	if resp {
		return udpPkt(t, 53, 50000, build(t, d))
	}
	return udpPkt(t, 50000, 53, build(t, d))
}

func frame(no int, data []byte) *Frame {
	return &Frame{No: no, Time: baseTS.Add(time.Duration(no) * time.Millisecond), Iface: "en0", Link: LinkEthernet, OrigLen: len(data), Data: data}
}

func find(nodes []*Node, field string) *Node {
	for _, n := range nodes {
		if n.Field == field {
			return n
		}
		if k := find(n.Kids, field); k != nil {
			return k
		}
	}
	return nil
}

func TestDissectProtocols(t *testing.T) {
	cases := []struct {
		name, proto, info, cls string
		data                   []byte
		field, value           string
	}{
		{"tcp syn", "TCP", "50000 → 443 [SYN]", "syn", tcpPkt(t, 50000, 443, 100, true, false, nil), "tcp.options.mss_val", "1460 байт"},
		{"tls sni", "TLS", "Client Hello (SNI=example.org)", "tls", tcpPkt(t, 50000, 443, 101, false, true, clientHello("example.org")), "tls.handshake.extensions_server_name", "example.org (к какому сайту подключается программа)"},
		{"http", "HTTP", "GET /index.html HTTP/1.1", "http", tcpPkt(t, 50001, 80, 1, false, true, []byte("GET /index.html HTTP/1.1\r\nHost: example.net\r\nUser-Agent: test\r\n\r\n")), "http.host", "example.net"},
		{"dns query", "DNS", "Запрос 0x1234 A example.com", "dns", dnsPkt(t, false), "dns.qry.name", "example.com"},
		{"dns answer", "DNS", "A 203.0.113.5", "dns", dnsPkt(t, true), "dns.a", "203.0.113.5"},
		{"arp", "ARP", "Кто имеет 198.51.100.20? Ответьте 192.0.2.10", "arp",
			build(t, eth(layers.EthernetTypeARP), &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: 1,
				SourceHwAddress: macA, SourceProtAddress: ipA, DstHwAddress: make([]byte, 6), DstProtAddress: ipB}), "arp.opcode", "запрос (1)"},
		{"ping", "ICMP", "Эхо-запрос (ping) id=0x0007, seq=3", "icmp",
			build(t, eth(layers.EthernetTypeIPv4), ip4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(8, 0), Id: 7, Seq: 3}, gopacket.Payload("abcdefgh")), "icmp.seq", "3"},
		{"ntp", "NTP", "NTP версия 4, клиент", "udp", udpPkt(t, 50002, 123, append([]byte{0x23}, make([]byte, 47)...)), "ntp.mode", "клиент"},
		{"quic", "QUIC", "QUIC Initial, DCID=0102030405060708", "tls", udpPkt(t, 50003, 443, append([]byte{0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0}, make([]byte, 30)...)), "quic.version", "0x00000001"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Dissect(frame(1, c.data), Ctx{Stream: 0}, true, nil)
			if r.Malformed {
				t.Fatalf("помечен повреждённым: %+v", r.Tree)
			}
			if r.Proto != c.proto || !strings.Contains(r.Info, c.info) || r.Class != c.cls {
				t.Fatalf("proto=%q info=%q cls=%q", r.Proto, r.Info, r.Class)
			}
			n := find(r.Tree, c.field)
			if n == nil || n.Value != c.value {
				t.Fatalf("поле %s: %+v", c.field, n)
			}
			if n.Off+n.Len > len(c.data) || n.Off < 0 {
				t.Fatalf("поле %s указывает за пределы кадра: %d+%d", c.field, n.Off, n.Len)
			}
		})
	}
}

func TestDissectIPv6AndMDNS(t *testing.T) {
	d := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte("printer.local"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN}}}
	u := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	ip := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolUDP, SrcIP: ip6A, DstIP: ip6B}
	u.SetNetworkLayerForChecksum(ip)
	data := build(t, eth(layers.EthernetTypeIPv6), ip, u, d)
	r := Dissect(frame(1, data), Ctx{Stream: -1}, false, map[string]bool{"*": true})
	if r.Proto != "MDNS" || r.Src != "2001:db8::a" || len(r.fields["ipv6.addr"]) != 2 || r.fields["dns.qry.name"][0].s != "printer.local" {
		t.Fatalf("%+v %v", r, r.fields["dns.qry.name"])
	}
}

func TestPktap(t *testing.T) {
	hdr := make([]byte, 156)
	le := binary.LittleEndian
	le.PutUint32(hdr, 156)
	le.PutUint32(hdr[8:], 1) // Ethernet
	copy(hdr[12:], "en0")
	le.PutUint32(hdr[52:], 4242)
	copy(hdr[56:], "curl")
	data := append(hdr, tcpPkt(t, 50000, 443, 100, true, false, nil)...)
	f := frame(1, data)
	f.Link = LinkPktap
	r := Dissect(f, Ctx{Stream: -1}, true, map[string]bool{"pktap.cmdname": true})
	if r.Proc != "curl (4242)" || r.Proto != "TCP" || r.fields["pktap.cmdname"][0].s != "curl" {
		t.Fatalf("proc=%q proto=%q", r.Proc, r.Proto)
	}
}

func TestFilters(t *testing.T) {
	s := NewSession()
	pkts := [][]byte{
		tcpPkt(t, 50000, 443, 100, true, false, nil),
		tcpPkt(t, 50000, 443, 101, false, true, clientHello("example.org")),
		dnsPkt(t, false),
		dnsPkt(t, true),
		tcpPkt(t, 50001, 80, 1, false, true, []byte("GET / HTTP/1.1\r\nHost: example.net\r\n\r\n")),
	}
	for i, p := range pkts {
		if err := s.Add(frame(i+1, p)); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]int{
		"":                                      5,
		"tcp":                                   3,
		"dns":                                   2,
		"!dns":                                  3,
		"tcp.port == 443":                       2,
		"tcp.port in {80 443}":                  3,
		"tcp.flags.syn == 1":                    1,
		"tcp.flags.syn == true && tcp.len == 0": 1,
		"ip.addr == 192.0.2.10":                 5,
		"ip.src == 198.51.100.0/24":             1, // ответ DNS
		"ip.dst != 198.51.100.20":               1,
		`tls.handshake.extensions_server_name == "example.org"`: 1,
		`tls.handshake.extensions_server_name contains "ample"`: 1,
		`http.host matches "^example\\.(net|com)$"`:             1,
		"dns.flags.response == 1 and dns.a == 203.0.113.5":      1,
		"frame.len > 100":               1,
		"eth.addr == 02:00:00:00:00:0A": 5,
		`frame contains "Host"`:         1,
		"tcp.payload contains 16:03:01": 1,
		"tcp.stream == 0":               2,
		"(udp or arp) && not tcp":       2,
	}
	for expr, want := range cases {
		idx, _, _, err := s.Matched(expr)
		if err != nil {
			t.Errorf("%q: %v", expr, err)
			continue
		}
		if len(idx) != want {
			t.Errorf("%q: %d пакетов, ждали %d", expr, len(idx), want)
		}
	}
	for _, bad := range []string{"tcp.prot == 1", "tcp.port >", "(tcp", "tcp.port > abc", `http.host matches "(("`, "tcp ==", "tcp.port in {", "\"x"} {
		if _, err := ParseFilter(bad); err == nil {
			t.Errorf("%q: ждали ошибку", bad)
		}
	}
	if _, err := ParseFilter(strings.Repeat("(", 60) + "tcp" + strings.Repeat(")", 60)); err == nil {
		t.Error("глубокая вложенность должна быть ошибкой")
	}
}

func TestFollowTCP(t *testing.T) {
	s := NewSession()
	add := func(p []byte) {
		if err := s.Add(frame(0, p)); err != nil {
			t.Fatal(err)
		}
	}
	add(tcpPkt(t, 50000, 80, 999, true, false, nil))
	add(tcpPkt(t, 50000, 80, 1000, false, true, []byte("GET / ")))
	add(tcpPkt(t, 50000, 80, 1000, false, true, []byte("GET / ")))             // повтор
	add(tcpPkt(t, 50000, 80, 1004, false, true, []byte("/ HTTP/1.1\r\n\r\n"))) // частично повторяет
	add(tcpPkt(t, 80, 50000, 5000, false, true, []byte("HTTP/1.1 200 OK\r\n\r\n")))
	add(tcpPkt(t, 50001, 80, 1, true, false, nil)) // другой поток
	st, err := s.Follow(2)
	if err != nil {
		t.Fatal(err)
	}
	var got [2]string
	for _, c := range st.Chunks {
		got[c.Dir] += string(c.Data)
	}
	if got[0] != "GET / HTTP/1.1\r\n\r\n" || got[1] != "HTTP/1.1 200 OK\r\n\r\n" || st.Filter != "tcp.stream == 0" || st.Packets != 5 {
		t.Fatalf("%q %+v", got, st)
	}
}

func TestPcapRoundTrip(t *testing.T) {
	s := NewSession()
	for i, p := range [][]byte{dnsPkt(t, false), dnsPkt(t, true)} {
		s.Add(frame(i+1, p))
	}
	frames, _ := s.Export("")
	var buf bytes.Buffer
	if err := WritePcapng(&buf, frames); err != nil {
		t.Fatal(err)
	}
	// файл должен читать и чужой код
	ng, err := pcapgo.NewNgReader(bytes.NewReader(buf.Bytes()), pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}
	if _, ci, err := ng.ReadPacketData(); err != nil || ci.CaptureLength != len(frames[0].Data) {
		t.Fatal(err, ci)
	}
	var got []*Frame
	if err := ReadCapture(bytes.NewReader(buf.Bytes()), func(f *Frame) error { got = append(got, f); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !bytes.Equal(got[1].Data, frames[1].Data) || !got[0].Time.Equal(frames[0].Time) || got[0].Iface != "en0" {
		t.Fatalf("%+v", got)
	}

	// классический pcap от pcapgo
	var classic bytes.Buffer
	w := pcapgo.NewWriterNanos(&classic)
	w.WriteFileHeader(65535, layers.LinkTypeEthernet)
	w.WritePacket(gopacket.CaptureInfo{Timestamp: baseTS, CaptureLength: len(frames[0].Data), Length: len(frames[0].Data)}, frames[0].Data)
	got = nil
	if err := ReadCapture(&classic, func(f *Frame) error { got = append(got, f); return nil }); err != nil || len(got) != 1 || !got[0].Time.Equal(baseTS) {
		t.Fatal(err, got)
	}
}

func TestBadFiles(t *testing.T) {
	hugePcap := make([]byte, 24+16)
	binary.LittleEndian.PutUint32(hugePcap, 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(hugePcap[20:], 1)
	binary.LittleEndian.PutUint32(hugePcap[24+8:], 0xffffffff) // пакет «на 4 ГБ»
	loopNg := []byte{0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 28, 0, 0, 0,
		6, 0, 0, 0, 0, 0, 0, 0} // блок длиной 0
	for name, b := range map[string][]byte{"huge": hugePcap, "zero block": loopNg, "junk": []byte("hello world"), "gzip": {0x1f, 0x8b, 8, 0}} {
		err := ReadCapture(bytes.NewReader(b), func(*Frame) error { return nil })
		if err == nil {
			t.Errorf("%s: ждали ошибку", name)
		}
	}
}

func TestStats(t *testing.T) {
	s := NewSession()
	for i, p := range [][]byte{dnsPkt(t, false), dnsPkt(t, true), tcpPkt(t, 50000, 443, 1, true, false, nil)} {
		s.Add(frame(i+1, p))
	}
	st := s.Stats("", "protocols", 0)
	if st.Protocols.Packets != 3 || st.Protocols.Kids[0].Name != "eth" {
		t.Fatalf("%+v", st.Protocols)
	}
	if c := s.Stats("", "conv-udp", 0).Convs; len(c) != 1 || c[0].PktsAB != 1 || c[0].PktsBA != 1 {
		t.Fatalf("%+v", c)
	}
	if e := s.Stats("", "end-ip", 0).Endpoints; len(e) != 2 || e[0].Packets != 3 {
		t.Fatalf("%+v", e)
	}
	if io := s.Stats("dns", "io", 0); len(io.IO) == 0 || io.Packets != 2 {
		t.Fatalf("%+v", io)
	}
}

// Пакеты, которые раньше роняли разборщики Wireshark, собраны по мотивам:
// циклические ссылки в DNS, опции нулевой длины, вложенные туннели.
func TestHostilePackets(t *testing.T) {
	// DNS: имя ссылается само на себя
	loopDNS := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1}
	// TCP: опция длиной 0
	zeroOpt := tcpPkt(t, 50000, 443, 1, false, true, nil)
	ihl := 14 + 20
	zeroOpt[ihl+12] = 0x60 // заголовок 24 байта
	zeroOpt = append(zeroOpt[:ihl+20], append([]byte{5, 0, 0, 0}, zeroOpt[ihl+20:]...)...)
	// IP в IP в IP…: глубже предела
	var tunnel []byte
	for i := 0; i < 10; i++ {
		h := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 4, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2}
		tunnel = append(tunnel, h...)
	}
	hostile := [][]byte{
		udpPkt(t, 50000, 53, loopDNS),
		zeroOpt,
		append(eth(layers.EthernetTypeIPv4).DstMAC[:0:0], append([]byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}, tunnel...)...),
	}
	for i, p := range hostile {
		start := time.Now()
		r := Dissect(frame(1, p), Ctx{Stream: -1}, true, map[string]bool{"*": true})
		if !r.Malformed {
			t.Errorf("пакет %d должен быть помечен повреждённым", i)
		}
		if time.Since(start) > time.Second {
			t.Errorf("пакет %d разбирался слишком долго", i)
		}
	}
}

func TestWritePcap(t *testing.T) {
	s := NewSession()
	s.Add(frame(1, dnsPkt(t, false)))
	s.Add(frame(2, dnsPkt(t, true)))
	frames, _ := s.Export("")
	var buf bytes.Buffer
	if err := WritePcap(&buf, frames); err != nil {
		t.Fatal(err)
	}
	// файл должен читать и чужой код
	r, err := pcapgo.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil || r.LinkType() != layers.LinkTypeEthernet {
		t.Fatal(err)
	}
	data, ci, err := r.ReadPacketData()
	if err != nil || !bytes.Equal(data, frames[0].Data) || !ci.Timestamp.Equal(frames[0].Time.Truncate(time.Microsecond)) {
		t.Fatal(err, ci)
	}
	n := 0
	if err := ReadCapture(&buf, func(*Frame) error { n++; return nil }); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	other := *frames[1]
	other.Link = 0
	if err := WritePcap(&buf, []*Frame{frames[0], &other}); !errors.Is(err, ErrMixedLinks) {
		t.Errorf("разные типы кадров: %v", err)
	}
}
