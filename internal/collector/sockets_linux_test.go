//go:build linux

package collector

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Смещения в tcp_info записаны числами: сверяем их с описанием структуры.
func TestTCPInfoOffsets(t *testing.T) {
	var i unix.TCPInfo
	for name, o := range map[string][2]uintptr{
		"rtt": {unsafe.Offsetof(i.Rtt), tcpiRTT}, "acked": {unsafe.Offsetof(i.Bytes_acked), tcpiAcked},
		"received": {unsafe.Offsetof(i.Bytes_received), tcpiReceived},
		"segs_out": {unsafe.Offsetof(i.Segs_out), tcpiSegsOut}, "segs_in": {unsafe.Offsetof(i.Segs_in), tcpiSegsIn},
	} {
		if o[0] != o[1] {
			t.Errorf("%s: %d, в коде %d", name, o[0], o[1])
		}
	}
}

func diagSample(family byte, local, remote netip.AddrPort, info []byte) []byte {
	ne := binary.NativeEndian
	b := make([]byte, diagMsgLen)
	b[0], b[1] = family, stEstablished
	binary.BigEndian.PutUint16(b[4:], local.Port())
	binary.BigEndian.PutUint16(b[6:], remote.Port())
	copy(b[8:], local.Addr().AsSlice())
	copy(b[24:], remote.Addr().AsSlice())
	ne.PutUint32(b[44:], 7)
	ne.PutUint32(b[68:], 4242)
	b = ne.AppendUint16(b, 5) // чужой атрибут с выравниванием
	b = ne.AppendUint16(b, 9)
	b = append(b, 1, 0, 0, 0)
	b = ne.AppendUint16(b, uint16(4+len(info)))
	b = ne.AppendUint16(b, diagInfo)
	return append(b, info...)
}

func TestParseDiag(t *testing.T) {
	ne := binary.NativeEndian
	info := make([]byte, tcpiSegsIn+4)
	ne.PutUint32(info[tcpiRTT:], 12500)
	ne.PutUint64(info[tcpiAcked:], 100)
	ne.PutUint64(info[tcpiReceived:], 5<<32)
	ne.PutUint32(info[tcpiSegsOut:], 3)
	ne.PutUint32(info[tcpiSegsIn:], 4)

	l, r := netip.MustParseAddrPort("192.0.2.5:50000"), netip.MustParseAddrPort("198.51.100.1:443")
	msg := diagSample(unix.AF_INET, l, r, info)
	s, ok := parseDiag(msg, unix.IPPROTO_TCP)
	if !ok || s.proto != "tcp4" || s.state != "Established" || s.local != l || s.remote != r || s.inode != 4242 || s.cookie != 7 ||
		s.out != 100 || s.in != 5<<32 || s.pktOut != 3 || s.pktIn != 4 || s.rttMs != 12.5 {
		t.Errorf("%+v", s)
	}
	// IPv4 через сокет IPv6 показываем как IPv4.
	mapped := func(a netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom16(a.Addr().As16()), a.Port())
	}
	if s, _ := parseDiag(diagSample(unix.AF_INET6, mapped(l), mapped(r), info), unix.IPPROTO_TCP); s.proto != "tcp4" || s.remote != r {
		t.Errorf("%+v", s)
	}
	l6, r6 := netip.MustParseAddrPort("[2001:db8::5]:1"), netip.MustParseAddrPort("[2001:db8::1]:53")
	if s, _ := parseDiag(diagSample(unix.AF_INET6, l6, r6, nil), unix.IPPROTO_UDP); s.proto != "udp6" || s.remote != r6 || s.state != "" {
		t.Errorf("%+v", s)
	}
	for i := range msg { // обрезанное сообщение не роняет агента
		parseDiag(msg[:i], unix.IPPROTO_TCP)
	}
}

func TestParseProcStat(t *testing.T) {
	p, ok := parseProcStat("42 (a) b (c) S 7 42 42 0 -1 4194304 1 0 0 0 1 2 3 4 20 0 1 0 98765 1 2 3")
	if !ok || p.comm != "a) b (c" || p.ppid != 7 || p.start != 98765 {
		t.Errorf("%+v %v", p, ok)
	}
	for _, s := range []string{"", ")(", "1 (x)", "1 (x) S 1 2"} {
		if _, ok := parseProcStat(s); ok {
			t.Errorf("%q принято", s)
		}
	}
}

func TestParseRoute(t *testing.T) {
	ne := binary.NativeEndian
	msg := make([]byte, unix.SizeofRtMsg)
	msg[0] = unix.AF_INET
	oif := ne.AppendUint32(ne.AppendUint16(ne.AppendUint16(nil, 8), unix.RTA_OIF), 3)
	gw := append(ne.AppendUint16(ne.AppendUint16(nil, 8), unix.RTA_GATEWAY), 192, 0, 2, 1)
	full := slices.Concat(msg, oif, gw)
	if i, g := parseRoute(full); i != 3 || g != "192.0.2.1" {
		t.Errorf("%d %q", i, g)
	}
	if i, g := parseRoute(slices.Concat(msg, oif)); i != 3 || g != "" {
		t.Errorf("VPN без шлюза: %d %q", i, g)
	}
	for i := range full {
		parseRoute(full[:i])
	}
}

func TestIfaceKind(t *testing.T) {
	root := t.TempDir()
	mk := func(path, text string) {
		p := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(text), 0o644)
	}
	mk("wlp2s0/uevent", "DEVTYPE=wlan\nINTERFACE=wlp2s0\n")
	mk("wlp2s0/device/x", "")
	mk("enp3s0/device/x", "")
	mk("virbr0/bridge/x", "")
	mk("wg0/uevent", "DEVTYPE=wireguard\n")
	mk("tun0/tun_flags", "0x1001")
	mk("docker0/bridge/x", "")
	mk("dummy0/uevent", "")
	for name, want := range map[string]string{"wlp2s0": "Wi-Fi", "enp3s0": "Ethernet", "virbr0": "Bridge", "wg0": "WireGuard",
		"tun0": "TUN/TAP", "docker0": "Docker", "dummy0": "", "lo": ""} {
		port, physical := ifaceKind(root, name)
		if port != want || physical != (want == "Wi-Fi" || want == "Ethernet") {
			t.Errorf("%s: %q %v", name, port, physical)
		}
		if k := describeLinuxIface(name, port, physical); k.title == "" || k.desc == "" || k.kind == "" {
			t.Errorf("%s: нет описания", name)
		}
	}
}

func TestParseNeigh(t *testing.T) {
	ne := binary.NativeEndian
	msg := func(state uint16, confirmed, updated uint32) []byte {
		b := make([]byte, unix.SizeofNdMsg)
		b[0] = unix.AF_INET
		ne.PutUint32(b[4:], 3)
		ne.PutUint16(b[8:], state)
		attr := func(typ uint16, v []byte) {
			b = ne.AppendUint16(b, uint16(4+len(v)))
			b = ne.AppendUint16(b, typ)
			b = append(b, v...)
			b = append(b, make([]byte, -len(v)&3)...)
		}
		attr(unix.NDA_DST, []byte{192, 0, 2, 7})
		attr(unix.NDA_LLADDR, []byte{2, 0, 0, 0, 0, 1})
		v := ne.AppendUint32(nil, confirmed)
		v = ne.AppendUint32(v, 0)
		v = ne.AppendUint32(v, updated)
		attr(unix.NDA_CACHEINFO, ne.AppendUint32(v, 1))
		return b
	}
	n, ok := parseNeigh(msg(unix.NUD_STALE, 90_000, 6000))
	if !ok || n.ip.String() != "192.0.2.7" || n.mac.String() != "02:00:00:00:00:01" || n.ifindex != 3 || n.age != time.Minute || !n.alive() {
		t.Errorf("%+v %v", n, ok)
	}
	for _, c := range []struct {
		state uint16
		age   uint32
		alive bool
	}{{unix.NUD_REACHABLE, 90_000, true}, {unix.NUD_STALE, 90_000, false}, {unix.NUD_FAILED, 0, false}, {unix.NUD_INCOMPLETE, 0, false}} {
		if n, _ := parseNeigh(msg(c.state, c.age, c.age)); n.alive() != c.alive {
			t.Errorf("%+v", c)
		}
	}
	full := msg(unix.NUD_STALE, 1, 1)
	for i := range full {
		parseNeigh(full[:i])
	}
}

func TestParsePasswdResolv(t *testing.T) {
	u := parsePasswd("root:x:0:0:root:/root:/bin/sh\ntoor:x:0:0::/:\nivan:x:1000:1000::/home/ivan:/bin/bash\nbad\n")
	if len(u) != 2 || u["0"] != "root" || u["1000"] != "ivan" {
		t.Errorf("%v", u)
	}
	if d := parseResolv("# nameserver 192.0.2.9\nnameserver 192.0.2.1\nsearch lan\nnameserver 192.0.2.1\nnameserver 2001:db8::1\n"); len(d) != 2 || d[1] != "2001:db8::1" {
		t.Errorf("%v", d)
	}
}

// Настоящее соединение: ядро отдаёт байты, а агент находит программу. Счётчик
// программы не уменьшается, когда соединение закрылось.
func TestLiveSockets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	const size = 100_000
	c.Write(make([]byte, size))
	tr := &sockTracker{socks: map[uint64]*sockMemo{}, procs: map[int]*processCounters{}, starts: map[int]uint64{}}
	pid := os.Getpid()
	_, port, _ := net.SplitHostPort(c.LocalAddr().String())
	var found *Connection
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(socksFresh) {
		conns, err := tr.connections(&pid)
		if err != nil {
			t.Fatal(err)
		}
		for i := range conns {
			if conns[i].LocalPort == port {
				found = &conns[i]
			}
		}
		if found != nil && found.BytesOut >= size {
			break
		}
	}
	if found == nil || found.BytesOut < size || found.BytesOut > size+10 || found.PacketsOut == 0 || found.Interface != "lo" ||
		found.State != "Established" || found.App != filepath.Base(os.Args[0]) || found.path != pidPath(pid) {
		t.Fatalf("%+v", found)
	}
	c.Close()
	time.Sleep(2 * socksFresh)
	procs, err := tr.counters()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range procs {
		if p.PID == pid && p.BytesOut >= size && p.BytesIn >= size {
			return
		}
	}
	t.Errorf("после закрытия: %+v", procs)
}

func TestProcessCard(t *testing.T) {
	cards, err := new(Collector).Processes(context.Background(), []int{os.Getpid(), 1 << 30})
	if err != nil || len(cards) != 1 {
		t.Fatalf("%v %+v", err, cards)
	}
	c := cards[0]
	if c.Path != pidPath(os.Getpid()) || len(c.SHA256) != 64 || c.User == "" || c.Started == nil || time.Since(*c.Started) > time.Hour || time.Since(*c.Started) < -2*time.Second {
		t.Errorf("%+v", c)
	}
	if !sameCode(os.Getpid()) || sameCode(0) || sameCode(1<<30) {
		t.Error("sameCode")
	}
}
