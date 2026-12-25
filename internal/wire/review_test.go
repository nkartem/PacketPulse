package wire

import (
	"context"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// seg собирает пакет TCP между любыми адресами. flags: S, A, R, P.
func seg(t testing.TB, src, dst string, sp, dp int, flags string, seq uint32, data string) []byte {
	tc := &layers.TCP{SrcPort: layers.TCPPort(sp), DstPort: layers.TCPPort(dp), Seq: seq, Window: 1000,
		SYN: strings.Contains(flags, "S"), ACK: strings.Contains(flags, "A"), RST: strings.Contains(flags, "R"), PSH: strings.Contains(flags, "P")}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	tc.SetNetworkLayerForChecksum(ip)
	return build(t, eth(layers.EthernetTypeIPv4), ip, tc, gopacket.Payload(data))
}

func arpAsk(t testing.TB, mac net.HardwareAddr, from, to string, op uint16) []byte {
	e := &layers.Ethernet{SrcMAC: mac, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeARP}
	return build(t, e, &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: op,
		SourceHwAddress: mac, SourceProtAddress: net.ParseIP(from).To4(), DstHwAddress: make([]byte, 6), DstProtAddress: net.ParseIP(to).To4()})
}

func nxPkt(t testing.TB, name string) []byte {
	d := &layers.DNS{ID: 1, QR: true, ResponseCode: layers.DNSResponseCodeNXDomain, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	return udpPkt(t, 53, 50000, build(t, d))
}

// reviewOf: пакеты идут через step друг за другом.
func reviewOf(t *testing.T, step time.Duration, own string, pkts ...[]byte) *Review {
	t.Helper()
	s := NewSession()
	for i, p := range pkts {
		f := frame(i+1, p)
		f.Time = baseTS.Add(time.Duration(i) * step)
		if err := s.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	r, err := s.Review(context.Background(), "", func(a netip.Addr) bool { return a.String() == own })
	if err != nil {
		t.Fatal(err)
	}
	// Каждый фильтр должен разбираться и находить хоть один пакет.
	check := func(what, f string) {
		if f == "" {
			return
		}
		if l := s.List(f, 0, 1); l.Error != nil || l.Matched == 0 {
			t.Errorf("фильтр %q (%s) ничего не находит: %+v", f, what, l.Error)
		}
	}
	for _, f := range r.Findings {
		check(f.Kind, f.Filter)
	}
	for _, f := range r.Flows {
		check("связь", f.Filter)
	}
	for _, l := range [][]Share{r.Protos, r.Hosts, r.Procs} {
		for _, x := range l {
			check(x.Name, x.Filter)
		}
	}
	n := 0
	for _, b := range r.Bars {
		n += b
	}
	if n != r.Packets {
		t.Errorf("столбики: %d пакетов из %d", n, r.Packets)
	}
	n = 0
	for _, f := range r.Flows {
		n += f.Packets
	}
	if n != r.Packets && r.FlowCount == len(r.Flows) {
		t.Errorf("связи: %d пакетов из %d", n, r.Packets)
	}
	return r
}

func kinds(r *Review) string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Kind+":"+f.Level)
	}
	return strings.Join(out, " ")
}

const (
	hostA = "192.168.1.10"
	hostB = "192.168.1.20"
	web   = "198.51.100.20"
)

func scanPkts(t testing.TB, server string) (out [][]byte) {
	for i := range 20 {
		out = append(out, seg(t, hostA, server, 50000+i, 20+i, "S", 1, ""), seg(t, server, hostA, 20+i, 50000+i, "RA", 0, ""))
	}
	return out
}

func sweepPkts(t testing.TB) (out [][]byte) {
	for i := range 20 {
		out = append(out, seg(t, hostA, "192.168.1."+itoa(100+i), 50000+i, 445, "S", 1, ""))
	}
	return out
}

func arpPkts(t testing.TB) (out [][]byte) {
	for i := range 30 {
		out = append(out, arpAsk(t, macA, hostA, "192.168.1."+itoa(100+i), 1))
	}
	return out
}

func TestReviewQuiet(t *testing.T) {
	r := reviewOf(t, time.Millisecond, "192.0.2.10", dnsPkt(t, false), dnsPkt(t, true),
		tcpPkt(t, 50000, 443, 1, true, false, nil), tcpPkt(t, 443, 50000, 1, true, true, nil),
		tcpPkt(t, 50000, 443, 2, false, true, clientHello("example.org")))
	if r.Level != "ok" || len(r.Findings) != 0 {
		t.Fatalf("%s %s", r.Level, kinds(r))
	}
	i := slices.IndexFunc(r.Flows, func(f Flow) bool { return f.App == "TLS" })
	if i < 0 {
		t.Fatalf("%+v", r.Flows)
	}
	f := r.Flows[i]
	if f.Client != "192.0.2.10" || !f.ClientSelf || f.Server != web || f.Host != "example.org" || f.Port != 443 || f.L4 != "TCP" || f.Packets != 3 || f.Up <= f.Down {
		t.Fatalf("%+v", f)
	}
}

func TestReviewBrands(t *testing.T) {
	flows := []Flow{{Brand: "YouTube", Server: "198.51.100.1", Packets: 2, Up: 1, Down: 9}, {Server: "198.51.100.2", Packets: 1},
		{Brand: "YouTube", Server: "2001:db8::1", Packets: 3, Down: 5}, {Brand: "YouTube", Server: "198.51.100.1", Packets: 1}}
	for i := range brandAddrs + 1 {
		flows = append(flows, Flow{Brand: "Steam", Server: "203.0.113." + itoa(i+1), Packets: 1})
	}
	got := brandShares(flows)
	if len(got) != 2 || got[0].Name != "YouTube" || got[0].Packets != 6 || got[0].Bytes != 15 ||
		got[0].Filter != "ip.addr == 198.51.100.1 || ipv6.addr == 2001:db8::1" {
		t.Fatalf("%+v", got)
	}
	if _, err := ParseFilter(got[0].Filter); err != nil {
		t.Error(err)
	}
	if got[1].Packets != brandAddrs+1 || got[1].Filter != "" {
		t.Errorf("много адресов: %+v", got[1])
	}
}

func TestReviewServerFirst(t *testing.T) {
	// Захват начался с ответа сервера: начал всё равно клиент.
	r := reviewOf(t, time.Millisecond, "", tcpPkt(t, 443, 50000, 1, true, true, nil), tcpPkt(t, 50000, 443, 2, false, true, []byte("x")))
	if f := r.Flows[0]; len(r.Flows) != 1 || f.Client != "192.0.2.10" || f.Port != 443 {
		t.Fatalf("%+v", r.Flows)
	}
	// SYN важнее номера порта: сканер может выбрать себе порт 80.
	r = reviewOf(t, time.Millisecond, "", seg(t, hostA, hostB, 80, 9000, "S", 1, ""), seg(t, hostB, hostA, 9000, 80, "SA", 1, ""))
	if f := r.Flows[0]; f.Client != hostA || f.Port != 9000 {
		t.Fatalf("%+v", f)
	}
}

func TestReviewScan(t *testing.T) {
	r := reviewOf(t, 50*time.Millisecond, "", scanPkts(t, hostB)...)
	if r.Level != "bad" || !strings.Contains(kinds(r), "scan:bad") || strings.Contains(kinds(r), "refused") {
		t.Fatalf("%s", kinds(r))
	}
	if f := r.Flows[0]; len(r.Flows) != 1 || f.Ports != 20 || f.Label != "suspicious" || f.Conns != 20 {
		t.Fatalf("%+v", r.Flows)
	}
	// PacketPulse сам проверяет соседей, но не чужие серверы.
	if r := reviewOf(t, 50*time.Millisecond, hostA, scanPkts(t, hostB)...); r.Level != "ok" || kinds(r) != "scan:info" {
		t.Fatalf("%s", kinds(r))
	}
	if r := reviewOf(t, 50*time.Millisecond, hostA, scanPkts(t, web)...); r.Level != "bad" {
		t.Fatalf("%s", kinds(r))
	}
	// Редкие попытки это не перебор, а отказы.
	if r := reviewOf(t, 2*time.Second, "", scanPkts(t, hostB)...); kinds(r) != "refused:info" {
		t.Fatalf("%s", kinds(r))
	}
}

func TestReviewSweepAndARP(t *testing.T) {
	r := reviewOf(t, 50*time.Millisecond, "", sweepPkts(t)...)
	if kinds(r) != "sweep:warn" || len(r.Flows) != 1 || r.Flows[0].Addrs != 20 {
		t.Fatalf("%s %+v", kinds(r), r.Flows)
	}
	if r := reviewOf(t, 50*time.Millisecond, "", arpPkts(t)...); kinds(r) != "arpscan:warn" || r.Flows[0].Label != "standard" || !r.Flows[0].Cast {
		t.Fatalf("%s %+v", kinds(r), r.Flows)
	}
	if r := reviewOf(t, 50*time.Millisecond, hostA, arpPkts(t)...); r.Level != "ok" {
		t.Fatalf("%s", kinds(r))
	}
	r = reviewOf(t, time.Second, "", arpAsk(t, macA, hostA, hostB, 2), arpAsk(t, macB, hostA, hostB, 2))
	if kinds(r) != "arp:warn" || !strings.Contains(r.Findings[0].Who, macB.String()) {
		t.Fatalf("%+v", r.Findings)
	}
	// 0.0.0.0 спрашивают все, кто проверяет свободный адрес.
	if r := reviewOf(t, time.Second, "", arpAsk(t, macA, "0.0.0.0", hostB, 1), arpAsk(t, macB, "0.0.0.0", hostB, 1)); r.Level != "ok" {
		t.Fatalf("%s", kinds(r))
	}
}

func TestReviewOpenAndAttacks(t *testing.T) {
	telnet := [][]byte{seg(t, hostA, hostB, 50000, 23, "S", 1, ""), seg(t, hostB, hostA, 23, 50000, "SA", 1, ""), seg(t, hostB, hostA, 23, 50000, "PA", 2, "login: ")}
	if r := reviewOf(t, time.Millisecond, "", telnet...); kinds(r) != "open:warn" || r.Flows[0].Label != "standard" {
		t.Fatalf("%s", kinds(r))
	}
	if r := reviewOf(t, time.Millisecond, "", telnet[:2]...); kinds(r) != "" {
		t.Fatalf("попытка соединиться это не данные: %s", kinds(r))
	}
	r := reviewOf(t, time.Millisecond, "", seg(t, hostA, hostB, 50000, 80, "PA", 1, "GET /?id=1'+union+select+1 HTTP/1.1\r\nHost: test.example\r\nAuthorization: Basic c2VjcmV0OnNlY3JldA==\r\n\r\n"))
	if kinds(r) != "attacks:bad auth:warn http:info" || r.Flows[0].Label != "suspicious" || r.Flows[0].Host != "test.example" {
		t.Fatalf("%s %+v", kinds(r), r.Flows)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Text+f.Who, "c2Vj") {
			t.Fatal("пароль попал в вывод")
		}
	}
}

func qualityPkts(t testing.TB) (out [][]byte) {
	for i := range 40 {
		out = append(out, seg(t, hostA, hostB, 50000, 5000, "PA", uint32(1+i*10), "0123456789"), seg(t, hostA, hostB, 50000, 5000, "PA", uint32(1+i*10), "0123456789"))
	}
	for i := range 12 { // разные порты назначения реже окна перебора
		out = append(out, seg(t, hostA, web, 51000+i, 443, "S", 1, ""))
	}
	for i := range 6 {
		out = append(out, seg(t, hostA, hostB, 52000+i, 81, "S", 1, ""), seg(t, hostB, hostA, 81, 52000+i, "RA", 1, ""))
	}
	for i := range 35 {
		out = append(out, nxPkt(t, "n"+itoa(i)+".example"))
	}
	for range 5 {
		d := &layers.DNS{ID: 1, QR: true, ResponseCode: layers.DNSResponseCodeServFail, Questions: []layers.DNSQuestion{{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
		out = append(out, udpPkt(t, 53, 50000, build(t, d)))
	}
	for range 150 {
		u := &layers.UDP{SrcPort: 5000, DstPort: 5001}
		ip := &layers.IPv4{Version: 4, TTL: 1, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(hostB).To4(), DstIP: net.IP{239, 1, 1, 1}}
		u.SetNetworkLayerForChecksum(ip)
		out = append(out, build(t, eth(layers.EthernetTypeIPv4), ip, u, gopacket.Payload("x")))
	}
	return append(out, tcpPkt(t, 50000, 443, 1, true, false, nil)[:40])
}

func TestReviewQuality(t *testing.T) {
	r := reviewOf(t, 20*time.Millisecond, "", qualityPkts(t)...)
	for _, k := range []string{"again:warn", "silent:warn", "refused:info", "noname:warn", "dnsfail:warn", "cast:warn", "malformed:info"} {
		if !strings.Contains(kinds(r), k) {
			t.Errorf("нет %s в %q", k, kinds(r))
		}
	}
}

func TestReviewFilterFileAndErrors(t *testing.T) {
	s := NewSession()
	if r, err := s.Review(context.Background(), "", nil); err != nil || r.Packets != 0 || r.Level != "ok" {
		t.Fatalf("%+v %v", r, err)
	}
	s.Reset("file", "a.pcap", "")
	for i, p := range scanPkts(t, hostB) {
		s.Add(frame(i+1, p))
	}
	mine := func(netip.Addr) bool { return true }
	if r, _ := s.Review(context.Background(), "", mine); r.Level != "bad" || r.Flows[0].ClientSelf {
		t.Fatal("в файле чужая сеть: адреса этого Mac там ничего не значат")
	}
	if r, _ := s.Review(context.Background(), "tcp.port == 21", nil); r.Packets != 2 || r.Level != "ok" {
		t.Fatalf("%+v", r)
	}
	if _, err := s.Review(context.Background(), "tcp ===", nil); err == nil {
		t.Fatal("нужна ошибка фильтра")
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, err := s.Review(ctx, "", nil); err == nil {
		t.Fatal("отмена должна останавливать разбор")
	}
}

// Мусор и обрезанные пакеты не должны ронять обзор.
func TestReviewHostile(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	s := NewSession()
	base := append(append(qualityPkts(t), arpPkts(t)...), scanPkts(t, hostB)...)
	for i := range 3000 {
		p := slices.Clone(base[rnd.Intn(len(base))])
		for range rnd.Intn(4) {
			p[rnd.Intn(len(p))] = byte(rnd.Intn(256))
		}
		f := frame(i+1, p[:rnd.Intn(len(p)+1)])
		f.Time = baseTS.Add(time.Duration(rnd.Intn(1e9)))
		f.Link = []int{LinkEthernet, LinkEthernet, LinkRaw, LinkNull, LinkPktap}[rnd.Intn(5)]
		s.Add(f)
	}
	r, err := s.Review(context.Background(), "", nil)
	if err != nil || r.Packets != 3000 {
		t.Fatal(err)
	}
	for _, f := range r.Flows {
		if _, err := ParseFilter(f.Filter); err != nil {
			t.Errorf("%q: %v", f.Filter, err)
		}
	}
}

func TestEnglishCoversReview(t *testing.T) {
	d := loadDict(t)
	var fs []Finding
	for _, own := range []string{"", hostA} {
		for _, p := range [][][]byte{scanPkts(t, hostB), sweepPkts(t), arpPkts(t), qualityPkts(t),
			{arpAsk(t, macA, hostA, hostB, 2), arpAsk(t, macB, hostA, hostB, 2)},
			{seg(t, hostA, hostB, 50000, 23, "PA", 1, "login"), seg(t, hostA, hostB, 50000, 80, "PA", 1, "GET /?id=1'+union+select+1 HTTP/1.1\r\nHost: a\r\nAuthorization: Basic eDp5\r\n\r\n")}} {
			fs = append(fs, reviewOf(t, 20*time.Millisecond, own, p...).Findings...)
		}
	}
	seen := map[string]bool{}
	for _, f := range fs {
		seen[f.Title] = true
		if left := d.leftover(f.Title + "\n" + f.Text); left != "" {
			t.Errorf("нет перевода для %q", left)
		}
	}
	if len(seen) != 17 {
		t.Errorf("проверены не все выводы: %d", len(seen))
	}
}

func BenchmarkReview(b *testing.B) {
	s := NewSession()
	base := append(qualityPkts(b), tcpPkt(b, 50000, 443, 101, false, true, clientHello("example.org")))
	for i := range 100_000 {
		s.Add(frame(i+1, base[i%len(base)]))
	}
	for b.Loop() {
		if _, err := s.Review(context.Background(), "", nil); err != nil {
			b.Fatal(err)
		}
	}
}
