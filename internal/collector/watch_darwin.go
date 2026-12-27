//go:build darwin

package collector

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nkartem/PacketPulse/internal/brand"
	"github.com/nkartem/PacketPulse/internal/store"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

// Перехват трафика одного устройства (ручной, вариант B). Mac на время
// встаёт посредником между устройством и роутером (ARP-перехват) и видит,
// куда это устройство ходит. Это вмешательство в чужое устройство:
// включается только вручную, работает лишь в своей сети, требует прав
// администратора, а при остановке ARP восстанавливается. По умолчанию
// выключено.

const (
	watchTTL    = 10 * time.Minute // сам выключится, если забыли остановить
	watchDestN  = 200              // сколько адресатов помним
	watchNamesN = 2000             // имён из DNS: их присылает чужое устройство
	arpInterval = 2 * time.Second  // как часто подтверждаем подмену ARP
)

// WatchDest это один адресат, куда ходило устройство.
type WatchDest struct {
	Addr    string    `json:"addr"`
	Host    string    `json:"host,omitempty"`    // имя из SNI/DNS/обратного DNS
	Brand   string    `json:"brand,omitempty"`   // известный сервис по этому имени
	Service string    `json:"service,omitempty"` // HTTPS, DNS, QUIC…
	Scope   string    `json:"scope"`             // internet | lan
	Packets uint64    `json:"packets"`
	Bytes   uint64    `json:"bytes"`
	Last    time.Time `json:"last"`
}

// WatchStatus это состояние перехвата для устройства.
type WatchStatus struct {
	Supported bool        `json:"supported"`
	Root      bool        `json:"root"`
	Active    bool        `json:"active"`
	IP        string      `json:"ip,omitempty"`
	Since     *time.Time  `json:"since,omitempty"`
	StopsAt   *time.Time  `json:"stopsAt,omitempty"`
	Error     string      `json:"error,omitempty"`
	Dests     []WatchDest `json:"dests"`
}

type watchSession struct {
	ip, mac   string
	gwIP      string
	iface     string
	ourMAC    net.HardwareAddr
	ourIP     net.IP
	targetMAC net.HardwareAddr
	gwMAC     net.HardwareAddr
	handle    *pcap.Handle
	cancel    context.CancelFunc
	started   time.Time
	fwdPrev   string
	spoofing  sync.WaitGroup // пока spoofLoop ещё может послать подмену

	mu    sync.Mutex
	dests map[string]*WatchDest
	names map[string]string    // ip -> имя из DNS
	sent  map[string][2]uint64 // адресат -> уже записанные {tx, пакеты}
}

var watch = struct {
	op     sync.Mutex // запуск и остановка идут по одному, берётся раньше mu
	closed bool       // агент завершается, под op

	mu   sync.Mutex
	sess *watchSession // не больше одного активного перехвата
}{}

// CloseWatch останавливает перехват перед выходом агента и дожидается, пока
// связи ARP восстановятся: иначе чужое устройство осталось бы без интернета, а
// Mac с включённой пересылкой пакетов. От SIGKILL и обесточивания это не
// спасёт, но таблица ARP устройства сама восстановится за несколько минут.
func CloseWatch() {
	watch.op.Lock()
	defer watch.op.Unlock()
	watch.closed = true
	stopSession("")
}

// stopSession останавливает перехват устройства ip, пустой ip: любой.
// Вызывать под watch.op.
func stopSession(ip string) {
	watch.mu.Lock()
	s := watch.sess
	if s == nil || ip != "" && s.ip != ip {
		watch.mu.Unlock()
		return
	}
	watch.sess = nil
	watch.mu.Unlock()
	s.stop()
}

// WatchStatusFor отдаёт состояние перехвата для устройства ip.
func (c *Collector) WatchStatusFor(ip string) WatchStatus {
	st := WatchStatus{Supported: true, Root: isRoot(), Dests: []WatchDest{}}
	watch.mu.Lock()
	s := watch.sess
	watch.mu.Unlock()
	if s == nil || s.ip != ip {
		return st
	}
	st.Active, st.IP = true, s.ip
	since := s.started
	stops := s.started.Add(watchTTL)
	st.Since, st.StopsAt = &since, &stops
	s.mu.Lock()
	for _, d := range s.dests {
		x := *d
		x.Brand, _ = brand.Of(x.Host, "")
		st.Dests = append(st.Dests, x)
	}
	s.mu.Unlock()
	sort.Slice(st.Dests, func(i, j int) bool {
		return st.Dests[i].Bytes > st.Dests[j].Bytes
	})
	return st
}

// WatchStart включает перехват трафика устройства ip. Любой прошлый перехват
// останавливается: разом ведём только один.
func (c *Collector) WatchStart(ip string) WatchStatus {
	st := WatchStatus{Supported: true, Root: isRoot(), Dests: []WatchDest{}}
	if !isRoot() {
		st.Error = "нужны права администратора: запустите агента через make agent-sudo"
		return st
	}
	watch.op.Lock()
	defer watch.op.Unlock()
	if watch.closed {
		st.Error = "агент завершает работу"
		return st
	}
	snap := c.Snapshot()
	self, selfP, ok := c.lanSelf(snap)
	gw := snap.Network.Gateway
	if !ok || gw == "" {
		st.Error = "не удалось определить свою сеть и роутер"
		return st
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() || !selfP.Masked().Contains(a) {
		st.Error = "перехват возможен только для устройства из вашей сети"
		return st
	}
	if ip == gw || ip == selfP.Addr().String() {
		st.Error = "роутер и сам Mac перехватывать нельзя"
		return st
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	macs := map[string]string{}
	if entries, err := readARPTable(ctx); err == nil {
		for _, e := range entries {
			macs[e[0]] = normMAC(e[1])
		}
	}
	tMAC, gMAC := macs[ip], macs[gw]
	ni, nerr := net.InterfaceByName(self.Name)
	if tMAC == "" || gMAC == "" || nerr != nil {
		st.Error = "устройство или роутер не отвечает по ARP, попробуйте ещё раз"
		return st
	}
	th, err := net.ParseMAC(tMAC)
	gh, _ := net.ParseMAC(gMAC)
	ourIP := selfP.Addr().As4()
	if err != nil {
		st.Error = "неверный MAC устройства"
		return st
	}

	h, err := pcap.OpenLive(self.Name, 65535, true, 200*time.Millisecond)
	if err != nil {
		st.Error = "не удалось открыть сеть для перехвата: " + err.Error()
		return st
	}
	_ = h.SetBPFFilter("ether host " + tMAC) // только кадры устройства

	stopSession("")
	wctx, wcancel := context.WithCancel(context.Background())
	s := &watchSession{
		ip: ip, mac: tMAC, gwIP: gw, iface: self.Name,
		ourMAC: ni.HardwareAddr, ourIP: net.IP(ourIP[:]), targetMAC: th, gwMAC: gh,
		handle: h, cancel: wcancel, started: time.Now(),
		dests: map[string]*WatchDest{}, names: map[string]string{},
	}
	s.fwdPrev = enableForwarding()
	watch.mu.Lock()
	watch.sess = s
	watch.mu.Unlock()

	s.spoofing.Go(func() { s.spoofLoop(wctx) })
	go s.captureLoop(wctx)
	go s.storeLoop(wctx)
	go func() { // сам остановится по таймеру
		select {
		case <-wctx.Done():
		case <-time.After(watchTTL):
			watch.op.Lock()
			defer watch.op.Unlock()
			if wctx.Err() == nil { // за это время могли начать новый перехват
				stopSession(ip)
			}
		}
	}()

	st.Active, st.IP = true, ip
	since := s.started
	stops := s.started.Add(watchTTL)
	st.Since, st.StopsAt = &since, &stops
	return st
}

// WatchStop останавливает перехват и восстанавливает ARP.
func (c *Collector) WatchStop(ip string) WatchStatus {
	watch.op.Lock()
	defer watch.op.Unlock()
	stopSession(ip)
	return WatchStatus{Supported: true, Root: isRoot(), Dests: []WatchDest{}}
}

func (s *watchSession) stop() {
	s.cancel()
	s.spoofing.Wait() // последняя подмена не должна уйти после восстановления
	s.flushToStore()  // дописываем перехваченное в базу
	s.restoreARP()
	restoreForwarding(s.fwdPrev)
	s.handle.Close()
}

// spoofLoop повторяет подмену: устройству «роутер — это я», роутеру
// «устройство — это я». Пакеты устройства тогда приходят на этот Mac.
func (s *watchSession) spoofLoop(ctx context.Context) {
	t := time.NewTicker(arpInterval)
	defer t.Stop()
	for {
		s.sendARP(s.targetMAC, s.gwIP, s.ip) // target: gw is-at ourMAC
		s.sendARP(s.gwMAC, s.ip, s.gwIP)     // gateway: target is-at ourMAC
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// restoreARP возвращает правильные соответствия (несколько раз для надёжности).
func (s *watchSession) restoreARP() {
	for i := 0; i < 4; i++ {
		s.sendARPFrom(s.gwMAC, s.gwIP, s.targetMAC, s.ip) // target: gw is-at gwMAC
		s.sendARPFrom(s.targetMAC, s.ip, s.gwMAC, s.gwIP) // gateway: target is-at targetMAC
		time.Sleep(150 * time.Millisecond)
	}
}

// sendARP шлёт устройству dstMAC ответ «spoofIP is-at ourMAC».
func (s *watchSession) sendARP(dstMAC net.HardwareAddr, spoofIP, dstIP string) {
	s.sendARPFrom(s.ourMAC, spoofIP, dstMAC, dstIP)
}

// sendARPFrom шлёт ARP-ответ «srcIP is-at srcMAC» в сторону dstMAC/dstIP.
func (s *watchSession) sendARPFrom(srcMAC net.HardwareAddr, srcIP string, dstMAC net.HardwareAddr, dstIP string) {
	sip, err1 := netip.ParseAddr(srcIP)
	dip, err2 := netip.ParseAddr(dstIP)
	if err1 != nil || err2 != nil {
		return
	}
	s4, d4 := sip.As4(), dip.As4()
	eth := layers.Ethernet{SrcMAC: s.ourMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeARP}
	arp := layers.ARP{
		AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
		HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPReply,
		SourceHwAddress: srcMAC, SourceProtAddress: s4[:],
		DstHwAddress: dstMAC, DstProtAddress: d4[:],
	}
	buf := gopacket.NewSerializeBuffer()
	if gopacket.SerializeLayers(buf, gopacket.SerializeOptions{}, &eth, &arp) == nil {
		s.handle.WritePacketData(buf.Bytes())
	}
}

// captureLoop читает кадры устройства и запоминает, куда оно ходит.
func (s *watchSession) captureLoop(ctx context.Context) {
	src := gopacket.NewPacketSource(s.handle, s.handle.LinkType())
	ch := src.Packets()
	for {
		select {
		case <-ctx.Done():
			return
		case pkt, ok := <-ch:
			if !ok {
				return
			}
			s.note(pkt)
		}
	}
}

func (s *watchSession) note(pkt gopacket.Packet) {
	net4 := pkt.Layer(layers.LayerTypeIPv4)
	if net4 == nil {
		return
	}
	ip := net4.(*layers.IPv4)
	srcIsTarget := ip.SrcIP.String() == s.ip
	if !srcIsTarget && ip.DstIP.String() != s.ip {
		return
	}
	remote := ip.DstIP
	if !srcIsTarget {
		remote = ip.SrcIP // ответ: адресат это отправитель
	}
	if remote.Equal(s.ourIP) || remote.IsLinkLocalMulticast() || remote.IsMulticast() {
		return
	}
	ra, _ := netip.AddrFromSlice(remote.To4())
	scope := "internet"
	if ra.IsPrivate() || ra.IsLoopback() {
		scope = "lan"
	}

	proto, port := "", 0
	if tcp := pkt.Layer(layers.LayerTypeTCP); tcp != nil {
		t := tcp.(*layers.TCP)
		port = int(t.DstPort)
		if !srcIsTarget {
			port = int(t.SrcPort)
		}
		proto = watchService(port, "TCP")
		if sni := tlsSNI(t.Payload); sni != "" {
			s.learnName(remote.String(), sni)
		}
	} else if udp := pkt.Layer(layers.LayerTypeUDP); udp != nil {
		u := udp.(*layers.UDP)
		port = int(u.DstPort)
		if !srcIsTarget {
			port = int(u.SrcPort)
		}
		proto = watchService(port, "UDP")
		if port == 53 || (!srcIsTarget && u.SrcPort == 53) {
			s.learnDNS(u.Payload)
		}
	}

	key := remote.String()
	s.mu.Lock()
	d := s.dests[key]
	if d == nil {
		if len(s.dests) >= watchDestN {
			s.mu.Unlock()
			return
		}
		d = &WatchDest{Addr: key, Scope: scope}
		s.dests[key] = d
	}
	d.Packets++
	d.Bytes += uint64(ip.Length)
	d.Last = time.Now()
	if proto != "" && d.Service == "" {
		d.Service = proto
	}
	if n := s.names[key]; n != "" {
		d.Host = n
	}
	s.mu.Unlock()
}

func (s *watchSession) learnName(ip, name string) {
	s.mu.Lock()
	if s.names[ip] == "" && len(s.names) < watchNamesN {
		s.names[ip] = name
	}
	if d := s.dests[ip]; d != nil && d.Host == "" {
		d.Host = name
	}
	s.mu.Unlock()
}

func (s *watchSession) learnDNS(payload []byte) {
	var dns layers.DNS
	if dns.DecodeFromBytes(payload, gopacket.NilDecodeFeedback) != nil || !dns.QR {
		return
	}
	for _, a := range dns.Answers {
		if a.IP != nil && a.Name != nil {
			s.learnName(a.IP.String(), string(a.Name))
		}
	}
}

func watchService(port int, proto string) string {
	switch port {
	case 443:
		if proto == "UDP" {
			return "QUIC"
		}
		return "HTTPS"
	case 80:
		return "HTTP"
	case 53:
		return "DNS"
	case 123:
		return "NTP"
	}
	return proto + " " + strconv.Itoa(port)
}

// storeLoop раз в полминуты пишет перехваченные адресаты в базу, чтобы их
// можно было разобрать потом (вкладка «Анализ»), и обновляет опознавалку
// устройства по доменам, к которым оно ходит.
func (s *watchSession) storeLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.flushToStore()
		}
	}
}

// flushToStore сохраняет текущие адресаты устройства и выведенную по ним
// опознавалку. Данные живут столько же, сколько журнал (7 дней).
func (s *watchSession) flushToStore() {
	if watchStore == nil {
		return
	}
	s.mu.Lock()
	flows := make([]store.DevFlow, 0, len(s.dests))
	var hosts []string
	for _, d := range s.dests {
		flows = append(flows, store.DevFlow{
			Addr: d.Addr, Port: portOf(d), Proto: d.Service, Site: d.Host,
			Rx: 0, Tx: d.Bytes, Packets: d.Packets, First: d.Last, Last: d.Last,
		})
		if d.Host != "" {
			hosts = append(hosts, d.Host)
		}
	}
	for _, n := range s.names {
		if n != "" {
			hosts = append(hosts, n)
		}
	}
	s.mu.Unlock()
	// SaveDevFlows накапливает счётчики, поэтому отдаём прирост с прошлого раза.
	flows = s.delta(flows)
	if err := watchStore.SaveDevFlows(s.mac, flows); err != nil {
		return
	}
	if typ, os, brand, why := identifyFromHosts(hosts); typ != "" || os != "" || brand != "" {
		watchStore.SaveDevID(s.mac, typ, os, brand, strings.Join(why, "|"), time.Now())
	}
}

// delta возвращает прирост байт/пакетов по каждому адресату с прошлого flush,
// чтобы в базе не было двойного счёта (SaveDevFlows накапливает).
func (s *watchSession) delta(cur []store.DevFlow) []store.DevFlow {
	if s.sent == nil {
		s.sent = map[string][2]uint64{}
	}
	out := cur[:0]
	for _, f := range cur {
		prev := s.sent[f.Addr]
		dtx, dpk := f.Tx-prev[0], f.Packets-prev[1]
		s.sent[f.Addr] = [2]uint64{f.Tx, f.Packets}
		if dtx == 0 && dpk == 0 {
			continue
		}
		f.Tx, f.Packets = dtx, dpk
		out = append(out, f)
	}
	return out
}

// portOf достаёт порт из сервиса, если он там есть (например "TCP 5228").
func portOf(d *WatchDest) string {
	parts := strings.Fields(d.Service)
	if len(parts) == 2 {
		return parts[1]
	}
	return ""
}

// ---------- переадресация пакетов, чтобы устройство не теряло связь ----------

func enableForwarding() string {
	prev := sysctlGet("net.inet.ip.forwarding")
	exec.Command("/usr/sbin/sysctl", "-w", "net.inet.ip.forwarding=1").Run()
	return prev
}

func restoreForwarding(prev string) {
	if prev == "0" || prev == "" {
		exec.Command("/usr/sbin/sysctl", "-w", "net.inet.ip.forwarding=0").Run()
	}
}

func sysctlGet(key string) string {
	out, err := exec.Command("/usr/sbin/sysctl", "-n", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func isRoot() bool { return captureEnabled() }
