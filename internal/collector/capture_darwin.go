//go:build darwin

package collector

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

// Захват пакетов через libpcap. Для доступа к /dev/bpf* нужны права
// администратора: агента запускают через sudo (см. README).

const (
	capSnaplen      = 4096 // сколько байт пакета читаем (чтобы найти имя сайта в TLS)
	capPerFlow      = 200  // последних пакетов на одно соединение
	capMaxFlows     = 400  // соединений в памяти
	capHexBytes     = 256  // сколько байт показываем в hex
	capLocalRefresh = 10 * time.Second
	capRefresh      = 10 * time.Second // как часто искать новые интерфейсы
)

type flowKey struct {
	proto        string // tcp или udp
	local, rmt   netip.Addr
	lport, rport uint16
}

type flow struct {
	pkts         []PacketInfo
	last         time.Time
	seenIn, seen uint64

	// чья это программа, см. apppackets_darwin.go
	app              string
	appSeen, appFrom time.Time
}

// packetHandle это открытый на чтение интерфейс (*pcap.Handle).
type packetHandle interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
	Close()
}

type capture struct {
	list func() ([]string, error)           // интерфейсы, которые стоит слушать
	open func(string) (packetHandle, error) // открыть интерфейс на чтение

	mu      sync.Mutex
	enabled bool
	err     string
	since   time.Time
	handles map[string]packetHandle // что слушаем сейчас
	flows   map[flowKey]*flow
	local   map[netip.Addr]bool
	localAt time.Time
	nextID  uint64

	// сырые пакеты для .pcap, см. export_darwin.go
	links      map[string]layers.LinkType
	raw, rawLo rawRing

	// имена сайтов, см. sites_darwin.go
	sites    recent[flowKey]
	dnsNames recent[netip.Addr]
	hellos   map[flowKey]*hello
	flights  map[flowKey]*flight

	attacks attackQueue // признаки атак, ждут отправки в уведомления
}

func newCapture(list func() ([]string, error), open func(string) (packetHandle, error)) *capture {
	return &capture{list: list, open: open, handles: map[string]packetHandle{}, flows: map[flowKey]*flow{},
		hellos: map[flowKey]*hello{}, flights: map[flowKey]*flight{},
		links: map[string]layers.LinkType{}, raw: rawRing{limit: rawLimit}, rawLo: rawRing{limit: rawLoLimit}}
}

var (
	cap0      = newCapture(listPcap, openPcap)
	startOnce sync.Once
)

const packetsSupported = true

// listPcap возвращает интерфейсы с адресами: без адресов они не интересны.
func listPcap() ([]string, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range devs {
		if len(d.Addresses) > 0 {
			names = append(names, d.Name)
		}
	}
	return names, nil
}

func openPcap(name string) (packetHandle, error) {
	h, err := pcap.OpenLive(name, capSnaplen, false, 200*time.Millisecond)
	if err != nil {
		return nil, err // не возвращаем nil *pcap.Handle внутри интерфейса
	}
	return h, nil
}

// StartCapture запускает захват и раз в capRefresh сверяет список
// интерфейсов: VPN и адаптеры могут появиться и исчезнуть в любой момент.
func StartCapture() {
	startOnce.Do(func() {
		c := cap0
		c.mu.Lock()
		c.since = time.Now()
		c.mu.Unlock()
		c.refresh()
		if !captureEnabled() && os.Geteuid() != 0 {
			return // прав нет, и сами они не появятся
		}
		go func() {
			for range time.Tick(capRefresh) {
				c.refresh()
			}
		}()
	})
}

// refresh открывает появившиеся интерфейсы и закрывает исчезнувшие.
func (c *capture) refresh() {
	before := c.names()
	names, err := c.list()
	if err != nil {
		c.mu.Lock()
		c.err = err.Error()
		c.mu.Unlock()
		return
	}

	var gone []packetHandle
	c.mu.Lock()
	for name, h := range c.handles {
		if !slices.Contains(names, name) {
			delete(c.handles, name)
			gone = append(gone, h)
		}
	}
	c.mu.Unlock()
	for _, h := range gone {
		h.Close() // ждёт, пока закончится чтение, поэтому без c.mu
	}

	var lastErr error
	for _, name := range names {
		c.mu.Lock()
		_, ok := c.handles[name]
		c.mu.Unlock()
		if ok {
			continue
		}
		h, err := c.open(name)
		if err != nil {
			lastErr = err
			continue
		}
		c.mu.Lock()
		c.handles[name], c.links[name] = h, h.LinkType()
		c.mu.Unlock()
		go c.loop(name, h)
	}

	c.mu.Lock()
	c.enabled = len(c.handles) > 0
	oldErr := c.err
	c.err = ""
	if !c.enabled && lastErr != nil {
		c.err = lastErr.Error()
	}
	enabled, newErr := c.enabled, c.err
	c.mu.Unlock()

	if after := c.names(); enabled && !slices.Equal(before, after) {
		log.Printf("захват пакетов включён: %s", strings.Join(after, ", "))
	} else if newErr != "" && newErr != oldErr {
		log.Printf("захват пакетов недоступен: %s (запустите агента через sudo)", newErr)
	}
}

// names возвращает интерфейсы, которые сейчас слушаем.
func (c *capture) names() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.namesLocked()
}

func (c *capture) namesLocked() []string { return slices.Sorted(maps.Keys(c.handles)) }

// loop читает пакеты, пока интерфейс жив. Если чтение оборвалось, убирает
// интерфейс из списка, и следующий refresh откроет его заново.
func (c *capture) loop(iface string, h packetHandle) {
	src := gopacket.NewPacketSource(h, h.LinkType())
	src.NoCopy = true
	for {
		pkt, err := src.NextPacket()
		if err == nil {
			c.handle(iface, pkt)
		} else if !errors.Is(err, pcap.NextErrorTimeoutExpired) {
			break
		}
	}
	c.mu.Lock()
	if c.handles[iface] == h {
		delete(c.handles, iface)
	}
	c.mu.Unlock()
	h.Close()
}

func (c *capture) localAddrs() map[netip.Addr]bool {
	if c.local != nil && time.Since(c.localAt) < capLocalRefresh {
		return c.local
	}
	m := map[netip.Addr]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				m[p.Addr().WithZone("")] = true
			}
		}
	}
	c.local, c.localAt = m, time.Now()
	return m
}

// flowOf возвращает отправителя и получателя TCP- или UDP-пакета.
func flowOf(pkt gopacket.Packet) (k flowKey, ok bool) {
	var src, dst netip.Addr
	switch ip := pkt.NetworkLayer().(type) {
	case *layers.IPv4:
		src, _ = netip.AddrFromSlice(ip.SrcIP.To4())
		dst, _ = netip.AddrFromSlice(ip.DstIP.To4())
	case *layers.IPv6:
		src, _ = netip.AddrFromSlice(ip.SrcIP)
		dst, _ = netip.AddrFromSlice(ip.DstIP)
	default:
		return
	}
	var proto string
	var sport, dport uint16
	switch t := pkt.TransportLayer().(type) {
	case *layers.TCP:
		proto, sport, dport = "tcp", uint16(t.SrcPort), uint16(t.DstPort)
	case *layers.UDP:
		proto, sport, dport = "udp", uint16(t.SrcPort), uint16(t.DstPort)
	default:
		return
	}
	return flowKey{proto, src, dst, sport, dport}, true
}

func (c *capture) handle(iface string, pkt gopacket.Packet) {
	c.learn(iface, pkt)
	outKey, ok := flowOf(pkt)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.keep(iface, outKey, pkt)
	if !ok {
		return
	}
	local := c.localAddrs()
	inKey := flowKey{outKey.proto, outKey.rmt, outKey.local, outKey.rport, outKey.lport}
	isOut, isIn := local[outKey.local], local[outKey.rmt]
	if !isOut && !isIn {
		return // чужой или широковещательный пакет
	}

	if isOut && !isIn {
		c.observe(iface, outKey, true, pkt)
	} else if isIn && !isOut {
		c.observe(iface, inKey, false, pkt)
	}

	c.nextID++
	info := describePacket(c.nextID, iface, pkt)
	if isOut {
		info.Dir = "out"
		c.add(outKey, info)
	}
	if isIn {
		in := info
		in.Dir = "in"
		c.add(inKey, in)
	}
}

// learnDHCP достаёт из DHCP-запроса клиента его MAC, имя (option 12) и класс
// поставщика (option 60). Ответы сервера пропускаем.
func learnDHCP(d *layers.DHCPv4) {
	var host, vendor string
	client := d.Operation == layers.DHCPOpRequest // только запросы от устройства
	for _, o := range d.Options {
		switch o.Type {
		case layers.DHCPOptMessageType:
			if len(o.Data) == 1 {
				switch layers.DHCPMsgType(o.Data[0]) {
				case layers.DHCPMsgTypeDiscover, layers.DHCPMsgTypeRequest, layers.DHCPMsgTypeInform:
					client = true
				default:
					client = false
				}
			}
		case layers.DHCPOptHostname:
			host = cleanDHCPText(o.Data, 64)
		case layers.DHCPOptClassID:
			vendor = cleanDHCPText(o.Data, 64)
		}
	}
	if client {
		noteDHCP(d.ClientHWAddr.String(), host, vendor)
	}
}

// cleanDHCPText оставляет только печатаемые символы: имя приходит из сети.
func cleanDHCPText(b []byte, max int) string {
	var sb strings.Builder
	for _, r := range string(b) {
		if r >= 0x20 && r != 0x7f && sb.Len() < max {
			sb.WriteRune(r)
		}
	}
	return strings.TrimSpace(sb.String())
}

func captureEnabled() bool {
	cap0.mu.Lock()
	defer cap0.mu.Unlock()
	return cap0.enabled
}

// learn узнаёт соседей по сети из любых пакетов, которые видит Mac:
// ARP-запросы и ответы, mDNS-объявления с именами и обычные пакеты
// от частных адресов (MAC берётся из Ethernet-заголовка). Заодно
// записывает, какие пакеты сосед шлёт этому Mac и что Mac шлёт ему.
func (c *capture) learn(iface string, pkt gopacket.Packet) {
	now := pkt.Metadata().Timestamp
	if now.IsZero() {
		now = time.Now()
	}
	size := pkt.Metadata().Length
	if size == 0 {
		size = len(pkt.Data())
	}
	c.mu.Lock()
	local := c.localAddrs()
	c.mu.Unlock()

	if a, ok := pkt.Layer(layers.LayerTypeARP).(*layers.ARP); ok {
		if len(a.SourceProtAddress) != 4 || len(a.DstProtAddress) != 4 {
			return
		}
		sip := netip.AddrFrom4([4]byte(a.SourceProtAddress))
		tip := netip.AddrFrom4([4]byte(a.DstProtAddress))
		if local[sip] {
			return // наши собственные ARP-запросы (в том числе поиск устройств) не интересны
		}
		noteDevice(sip.String(), net.HardwareAddr(a.SourceHwAddress).String(), iface, "", "capture")
		dir, sum := "bcast", "ARP-запрос: «у кого адрес "+tip.String()+"?»"
		if a.Operation == layers.ARPReply {
			dir, sum = "in", "ARP-ответ: «"+sip.String()+" это я, мой MAC "+net.HardwareAddr(a.SourceHwAddress).String()+"»"
		} else if local[tip] {
			dir, sum = "in", "ARP-запрос к этому Mac: «у кого адрес "+tip.String()+"?»"
		}
		if sip == tip {
			sum = "ARP-объявление: устройство сообщает всем свой адрес"
		}
		noteTraffic(DevPacket{Time: now, Device: sip.String(), Dir: dir, Proto: "ARP", Src: sip.String(), Dst: tip.String(),
			Size: size, Kind: "ARP", Summary: sum})
		return
	}
	ip4, ok := pkt.NetworkLayer().(*layers.IPv4)
	if !ok {
		return
	}
	// DHCP: устройство при получении адреса сообщает своё имя — так узнаём
	// телефоны со случайным MAC, которые молчат в mDNS.
	if dh, ok := pkt.Layer(layers.LayerTypeDHCPv4).(*layers.DHCPv4); ok {
		learnDHCP(dh)
		return
	}
	src, _ := netip.AddrFromSlice(ip4.SrcIP.To4())
	dst, _ := netip.AddrFromSlice(ip4.DstIP.To4())
	var dev netip.Addr
	var dir string
	switch {
	case src.IsPrivate() && !local[src]:
		dev = src
		switch {
		case local[dst]:
			dir = "in"
		case dst.IsMulticast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || dst.As4()[3] == 255:
			dir = "bcast"
		}
	case local[src] && dst.IsPrivate() && !local[dst]:
		dev, dir = dst, "out"
	default:
		return
	}

	mac := ""
	if eth, ok := pkt.LinkLayer().(*layers.Ethernet); ok && dev == src {
		mac = eth.SrcMAC.String()
	}
	name := ""
	if udp, ok := pkt.TransportLayer().(*layers.UDP); ok && dev == src && (udp.SrcPort == 5353 || udp.DstPort == 5353) {
		dns := &layers.DNS{}
		if dns.DecodeFromBytes(udp.Payload, gopacket.NilDecodeFeedback) == nil && dns.QR {
			for _, rr := range append(dns.Answers, dns.Additionals...) {
				if rr.Type != layers.DNSTypeA || rr.IP == nil {
					continue
				}
				n := strings.TrimSuffix(strings.TrimSuffix(string(rr.Name), "."), ".local")
				if a, ok := netip.AddrFromSlice(rr.IP.To4()); ok {
					if a == src {
						name = n
					} else {
						noteDevice(a.String(), "", iface, n, "mdns")
					}
				}
			}
		}
	}
	if dev == src {
		noteDevice(src.String(), mac, iface, name, "capture")
	}
	if dir == "" {
		return // сосед пишет кому-то другому
	}
	proto, kind, sum, sport, dport := lanLabel(pkt)
	p := DevPacket{Time: now, Device: dev.String(), Dir: dir, Proto: proto, Src: src.String(), Dst: dst.String(),
		Size: size, Kind: kind, Summary: sum}
	if sport != "" {
		p.Src += ":" + sport
		p.Dst += ":" + dport
	}
	noteTraffic(p)
}

// lanKinds объясняет типичные «разговоры» устройств в локальной сети.
var lanKinds = map[string][2]string{
	"5353":  {"mDNS", "Bonjour: устройство объявляет о себе или ищет принтеры, AirPlay, AirDrop и т. п."},
	"1900":  {"SSDP", "UPnP: поиск умных устройств (телевизоры, медиасерверы, роутер)"},
	"5355":  {"LLMNR", "Windows ищет компьютер по имени"},
	"137":   {"NetBIOS", "Windows: имена компьютеров в сети"},
	"138":   {"NetBIOS", "Windows: рассылка по сети"},
	"67":    {"DHCP", "получение IP-адреса от роутера"},
	"68":    {"DHCP", "получение IP-адреса от роутера"},
	"53":    {"DNS", "запрос адреса сайта"},
	"123":   {"NTP", "сверка времени"},
	"7000":  {"AirPlay", "передача экрана или звука на Apple TV / колонку"},
	"3702":  {"WS-Discovery", "поиск принтеров и сканеров (Windows)"},
	"6970":  {"Spotify", "Spotify Connect ищет колонки"},
	"57621": {"Spotify", "Spotify Connect ищет колонки"},
	"9":     {"Discard", "пустой пакет: так PacketPulse ищет устройства в сети"},
	"445":   {"SMB", "общие папки"},
	"548":   {"AFP", "общие папки Mac"},
	"22":    {"SSH", "удалённый вход"},
	"80":    {"HTTP", "веб-страница (например, интерфейс роутера)"},
	"443":   {"HTTPS", "защищённое веб-соединение"},
	"631":   {"IPP", "печать на принтер"},
	"9100":  {"RAW-печать", "печать на принтер"},
}

// lanLabel даёт пакету короткое имя и объяснение.
func lanLabel(pkt gopacket.Packet) (proto, kind, sum, sport, dport string) {
	if icmp, ok := pkt.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4); ok {
		switch icmp.TypeCode.Type() {
		case layers.ICMPv4TypeEchoRequest:
			return "ICMP", "ping", "пинг: «ты здесь?»", "", ""
		case layers.ICMPv4TypeEchoReply:
			return "ICMP", "ping", "ответ на пинг: «да, я здесь»", "", ""
		}
		return "ICMP", "ICMP", "служебное сообщение ICMP: " + icmp.TypeCode.String(), "", ""
	}
	if pkt.Layer(layers.LayerTypeIGMP) != nil {
		return "IGMP", "IGMP", "устройство подписывается на групповую рассылку (multicast)", "", ""
	}
	var payload []byte
	switch t := pkt.TransportLayer().(type) {
	case *layers.TCP:
		proto, sport, dport, payload = "TCP", strconv.Itoa(int(t.SrcPort)), strconv.Itoa(int(t.DstPort)), t.Payload
	case *layers.UDP:
		proto, sport, dport, payload = "UDP", strconv.Itoa(int(t.SrcPort)), strconv.Itoa(int(t.DstPort)), t.Payload
	default:
		return "IP", "IP", "IP-пакет", "", ""
	}
	if k, ok := lanKinds[dport]; ok {
		kind, sum = k[0], k[1]
	} else if k, ok := lanKinds[sport]; ok {
		kind, sum = k[0], k[1]
	} else if s := serviceName(strings.ToLower(proto), dport, sport); s != "" {
		kind, sum = s, s
	} else {
		lo := dport
		if a, b := atoiOr(sport), atoiOr(dport); a < b {
			lo = sport
		}
		kind, sum = proto+" :"+lo, proto+"-пакет на порт "+lo
	}
	if app, _ := describeApp(pkt, payload); app != "" {
		sum = app
	}
	return
}

func atoiOr(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 1 << 30
	}
	return n
}

func (c *capture) add(k flowKey, p PacketInfo) {
	f := c.flows[k]
	if f == nil {
		if len(c.flows) >= capMaxFlows {
			c.evict()
		}
		f = &flow{}
		c.flows[k] = f
	}
	f.last = p.Time
	if p.Dir == "in" {
		f.seenIn++
	} else {
		f.seen++
	}
	if len(f.pkts) >= capPerFlow {
		copy(f.pkts, f.pkts[1:])
		f.pkts = f.pkts[:len(f.pkts)-1]
	}
	f.pkts = append(f.pkts, p)
}

// evict выбрасывает самое давнее соединение.
func (c *capture) evict() {
	var oldK flowKey
	var oldT time.Time
	first := true
	for k, f := range c.flows {
		if first || f.last.Before(oldT) {
			oldK, oldT, first = k, f.last, false
		}
	}
	delete(c.flows, oldK)
}

// Packets возвращает перехваченные пакеты соединения.
func Packets(q PacketQuery) PacketsResult {
	c := cap0
	c.mu.Lock()
	defer c.mu.Unlock()
	res := PacketsResult{Supported: true, Enabled: c.enabled, Error: c.err, Interfaces: c.namesLocked(), Since: c.since, Packets: []PacketInfo{}}

	proto := strings.TrimRight(q.Proto, "46")
	la, err1 := netip.ParseAddr(stripZone(q.LocalAddr))
	ra, err2 := netip.ParseAddr(stripZone(q.RemoteAddr))
	lp, _ := strconv.Atoi(q.LocalPort)
	rp, _ := strconv.Atoi(q.RemotePort)
	if err1 != nil {
		return res
	}
	var flows []*flow
	if err2 == nil {
		if f := c.flows[flowKey{proto, la, ra, uint16(lp), uint16(rp)}]; f != nil {
			flows = append(flows, f)
		}
	} else {
		// Удалённый адрес "*": собираем все пакеты на этот локальный порт.
		for k, f := range c.flows {
			if k.proto == proto && k.lport == uint16(lp) && (k.local == la || la.IsUnspecified()) {
				flows = append(flows, f)
			}
		}
	}
	for _, f := range flows {
		res.SeenIn += f.seenIn
		res.SeenOut += f.seen
		for _, p := range f.pkts {
			if q.Dir == "" || q.Dir == p.Dir {
				res.Packets = append(res.Packets, p)
			}
		}
	}
	return res
}

// ---------- разбор пакета ----------

var tcpStateHints = map[string]string{
	"SYN": "просьба открыть соединение", "ACK": "подтверждение получения", "PSH": "данные нужно сразу отдать программе",
	"FIN": "просьба закрыть соединение", "RST": "резкий разрыв соединения", "URG": "срочные данные",
	"ECE": "сигнал о перегрузке сети", "CWR": "отправитель снизил скорость",
}

func describePacket(id uint64, iface string, pkt gopacket.Packet) PacketInfo {
	md := pkt.Metadata()
	p := PacketInfo{ID: id, Time: md.Timestamp, Interface: iface, Length: md.Length}
	data := pkt.Data()
	if len(data) > capHexBytes {
		data = data[:capHexBytes]
	}
	p.Hex = hex.EncodeToString(data)

	for _, l := range pkt.Layers() {
		switch v := l.(type) {
		case *layers.Ethernet:
			p.Layers = append(p.Layers, Layer{"Ethernet (канальный уровень)", []Field{
				{"MAC отправителя", v.SrcMAC.String(), ""},
				{"MAC получателя", v.DstMAC.String(), ""},
				{"Тип", v.EthernetType.String(), ""},
			}})
		case *layers.Loopback:
			p.Layers = append(p.Layers, Layer{"Loopback", []Field{{"Семейство", v.Family.String(), "пакет внутри этого компьютера"}}})
		case *layers.IPv4:
			p.Layers = append(p.Layers, Layer{"IPv4 (сетевой уровень)", []Field{
				{"Отправитель", v.SrcIP.String(), ""},
				{"Получатель", v.DstIP.String(), ""},
				{"TTL", strconv.Itoa(int(v.TTL)), "сколько маршрутизаторов пакет ещё может пройти"},
				{"Протокол", v.Protocol.String(), ""},
				{"Длина", strconv.Itoa(int(v.Length)) + " байт", ""},
				{"ID", strconv.Itoa(int(v.Id)), "номер пакета для сборки фрагментов"},
				{"Флаги", v.Flags.String(), "DF = не дробить пакет"},
				{"Смещение фрагмента", strconv.Itoa(int(v.FragOffset)), ""},
				{"TOS / DSCP", fmt.Sprintf("0x%02x", v.TOS), "приоритет трафика"},
				{"Контрольная сумма", fmt.Sprintf("0x%04x", v.Checksum), ""},
			}})
		case *layers.IPv6:
			p.Layers = append(p.Layers, Layer{"IPv6 (сетевой уровень)", []Field{
				{"Отправитель", v.SrcIP.String(), ""},
				{"Получатель", v.DstIP.String(), ""},
				{"Hop limit", strconv.Itoa(int(v.HopLimit)), "сколько маршрутизаторов пакет ещё может пройти"},
				{"Следующий заголовок", v.NextHeader.String(), ""},
				{"Длина данных", strconv.Itoa(int(v.Length)) + " байт", ""},
				{"Класс трафика", fmt.Sprintf("0x%02x", v.TrafficClass), ""},
				{"Метка потока", strconv.Itoa(int(v.FlowLabel)), ""},
			}})
		case *layers.TCP:
			p.Proto = "TCP"
			flags := tcpFlags(v)
			p.Flags = flags
			fl := make([]string, 0, len(flags))
			for _, f := range flags {
				fl = append(fl, f+" ("+tcpStateHints[f]+")")
			}
			var opts []string
			for _, o := range v.Options {
				if o.OptionType == layers.TCPOptionKindNop || o.OptionType == layers.TCPOptionKindEndList {
					continue
				}
				opts = append(opts, tcpOption(o))
			}
			p.Layers = append(p.Layers, Layer{"TCP (транспортный уровень)", []Field{
				{"Порт отправителя", v.SrcPort.String(), ""},
				{"Порт получателя", v.DstPort.String(), ""},
				{"Флаги", strings.Join(fl, ", "), ""},
				{"Номер последовательности", strconv.FormatUint(uint64(v.Seq), 10), "номер первого байта данных в потоке"},
				{"Номер подтверждения", strconv.FormatUint(uint64(v.Ack), 10), "до какого байта всё получено"},
				{"Окно", strconv.Itoa(int(v.Window)), "сколько байт получатель готов принять"},
				{"Длина заголовка", strconv.Itoa(int(v.DataOffset)*4) + " байт", ""},
				{"Опции", strings.Join(opts, ", "), ""},
				{"Контрольная сумма", fmt.Sprintf("0x%04x", v.Checksum), ""},
				{"Данных", strconv.Itoa(len(v.Payload)) + " байт", ""},
			}})
			p.PayloadLen = len(v.Payload)
		case *layers.UDP:
			p.Proto = "UDP"
			p.Layers = append(p.Layers, Layer{"UDP (транспортный уровень)", []Field{
				{"Порт отправителя", v.SrcPort.String(), ""},
				{"Порт получателя", v.DstPort.String(), ""},
				{"Длина", strconv.Itoa(int(v.Length)) + " байт", ""},
				{"Контрольная сумма", fmt.Sprintf("0x%04x", v.Checksum), ""},
			}})
			p.PayloadLen = len(v.Payload)
		case *layers.DNS:
			fields := []Field{{"Тип", map[bool]string{false: "запрос", true: "ответ"}[v.QR], ""}, {"ID", strconv.Itoa(int(v.ID)), ""}}
			for _, q := range v.Questions {
				fields = append(fields, Field{"Вопрос", string(q.Name) + " " + q.Type.String(), ""})
			}
			for _, a := range v.Answers {
				fields = append(fields, Field{"Ответ", dnsAnswer(a), ""})
			}
			if v.QR {
				fields = append(fields, Field{"Код ответа", v.ResponseCode.String(), ""})
			}
			p.Layers = append(p.Layers, Layer{"DNS", fields})
		}
	}

	if nl := pkt.NetworkLayer(); nl != nil {
		s, d := nl.NetworkFlow().Endpoints()
		if tl := pkt.TransportLayer(); tl != nil {
			ts, td := tl.TransportFlow().Endpoints()
			p.Src = joinHostPort(s.String(), ts.String())
			p.Dst = joinHostPort(d.String(), td.String())
		}
	}

	var payload []byte
	if tl := pkt.TransportLayer(); tl != nil {
		payload = tl.LayerPayload()
	}
	app, appLayer := describeApp(pkt, payload)
	if appLayer != nil {
		p.Layers = append(p.Layers, *appLayer)
	}
	p.Summary = summary(p, app)
	return p
}

func joinHostPort(h, port string) string {
	if strings.Contains(h, ":") {
		return "[" + h + "]:" + port
	}
	return h + ":" + port
}

func tcpFlags(t *layers.TCP) []string {
	var f []string
	add := func(on bool, n string) {
		if on {
			f = append(f, n)
		}
	}
	add(t.SYN, "SYN")
	add(t.ACK, "ACK")
	add(t.PSH, "PSH")
	add(t.FIN, "FIN")
	add(t.RST, "RST")
	add(t.URG, "URG")
	add(t.ECE, "ECE")
	add(t.CWR, "CWR")
	return f
}

func tcpOption(o layers.TCPOption) string {
	switch o.OptionType {
	case layers.TCPOptionKindMSS:
		if len(o.OptionData) == 2 {
			return "MSS " + strconv.Itoa(int(binary.BigEndian.Uint16(o.OptionData)))
		}
	case layers.TCPOptionKindWindowScale:
		if len(o.OptionData) == 1 {
			return "масштаб окна ×" + strconv.Itoa(1<<o.OptionData[0])
		}
	case layers.TCPOptionKindSACKPermitted:
		return "SACK разрешён"
	case layers.TCPOptionKindTimestamps:
		return "метки времени"
	case layers.TCPOptionKindSACK:
		return "SACK"
	}
	return o.OptionType.String()
}

func dnsAnswer(a layers.DNSResourceRecord) string {
	s := string(a.Name) + " " + a.Type.String() + " "
	switch {
	case a.IP != nil:
		s += a.IP.String()
	case len(a.CNAME) > 0:
		s += string(a.CNAME)
	case len(a.PTR) > 0:
		s += string(a.PTR)
	}
	return s + " (TTL " + strconv.Itoa(int(a.TTL)) + " с)"
}

// describeApp пытается понять содержимое: TLS, QUIC, HTTP.
func describeApp(pkt gopacket.Packet, b []byte) (string, *Layer) {
	if dns, ok := pkt.Layer(layers.LayerTypeDNS).(*layers.DNS); ok {
		if len(dns.Questions) > 0 {
			q := string(dns.Questions[0].Name)
			if dns.QR {
				return "DNS-ответ: " + q, nil
			}
			return "DNS-запрос: какой адрес у " + q + "?", nil
		}
	}
	if len(b) == 0 {
		return "", nil
	}
	// TLS запись: тип, версия 0x03xx, длина
	if len(b) >= 5 && b[1] == 0x03 && b[0] >= 0x14 && b[0] <= 0x17 {
		recLen := int(binary.BigEndian.Uint16(b[3:5]))
		ver := map[byte]string{1: "TLS 1.0", 2: "TLS 1.1", 3: "TLS 1.2+", 0: "SSL 3.0"}[b[2]]
		fields := []Field{{"Версия записи", ver, ""}, {"Длина записи", strconv.Itoa(recLen) + " байт", ""}}
		switch b[0] {
		case 0x17:
			fields = append(fields, Field{"Тип", "Application Data", "зашифрованные данные программы, прочитать нельзя"})
			return "TLS: зашифрованные данные", &Layer{"TLS (шифрование)", fields}
		case 0x15:
			return "TLS: предупреждение (alert)", &Layer{"TLS (шифрование)", append(fields, Field{"Тип", "Alert", ""})}
		case 0x14:
			return "TLS: смена шифра", &Layer{"TLS (шифрование)", append(fields, Field{"Тип", "Change Cipher Spec", ""})}
		case 0x16:
			if len(b) > 5 {
				switch b[5] {
				case 1:
					sni := tlsSNI(b)
					fields = append(fields, Field{"Тип", "Client Hello", "клиент начинает защищённое соединение"})
					if sni != "" {
						fields = append(fields, Field{"Имя сервера (SNI)", sni, "к какому сайту подключается программа"})
						return "TLS Client Hello → " + sni, &Layer{"TLS (шифрование)", fields}
					}
					return "TLS Client Hello", &Layer{"TLS (шифрование)", fields}
				case 2:
					return "TLS Server Hello", &Layer{"TLS (шифрование)", append(fields, Field{"Тип", "Server Hello", "сервер отвечает на рукопожатие"})}
				}
			}
			return "TLS: рукопожатие", &Layer{"TLS (шифрование)", append(fields, Field{"Тип", "Handshake", ""})}
		}
	}
	for _, m := range []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "HTTP/1."} {
		if strings.HasPrefix(string(b), m) {
			line, _, _ := strings.Cut(string(b), "\r\n")
			return "HTTP: " + line, &Layer{"HTTP", []Field{{"Первая строка", line, ""}}}
		}
	}
	if udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP); ok && (udp.SrcPort == 443 || udp.DstPort == 443) {
		kind := "короткий заголовок (данные)"
		if b[0]&0x80 != 0 {
			kind = "длинный заголовок (установка соединения)"
		}
		return "QUIC: зашифрованные данные", &Layer{"QUIC (HTTP/3)", []Field{{"Заголовок", kind, "QUIC шифрует почти всё содержимое"}}}
	}
	return "", nil
}

// tlsSNI достаёт имя сервера из TLS Client Hello.
func tlsSNI(b []byte) string {
	defer func() { recover() }()
	i := 5 + 4 + 2 + 32 // заголовок записи, заголовок handshake, версия, random
	i += 1 + int(b[i])  // session id
	i += 2 + int(binary.BigEndian.Uint16(b[i:]))
	i += 1 + int(b[i]) // compression
	end := i + 2 + int(binary.BigEndian.Uint16(b[i:]))
	i += 2
	for i+4 <= end && i+4 <= len(b) {
		typ := binary.BigEndian.Uint16(b[i:])
		l := int(binary.BigEndian.Uint16(b[i+2:]))
		if typ == 0 && i+9 <= len(b) {
			n := int(binary.BigEndian.Uint16(b[i+7:]))
			if i+9+n <= len(b) {
				return string(b[i+9 : i+9+n])
			}
		}
		i += 4 + l
	}
	return ""
}

func summary(p PacketInfo, app string) string {
	if app != "" {
		return app
	}
	if p.Proto == "TCP" {
		has := func(f string) bool {
			for _, x := range p.Flags {
				if x == f {
					return true
				}
			}
			return false
		}
		switch {
		case has("SYN") && has("ACK"):
			return "Согласие открыть соединение (SYN-ACK)"
		case has("SYN"):
			return "Просьба открыть соединение (SYN)"
		case has("RST"):
			return "Разрыв соединения (RST)"
		case has("FIN"):
			return "Закрытие соединения (FIN)"
		case p.PayloadLen > 0:
			return fmt.Sprintf("Данные, %d байт", p.PayloadLen)
		case has("ACK"):
			return "Подтверждение получения (ACK)"
		}
	}
	if p.PayloadLen > 0 {
		return fmt.Sprintf("%s, %d байт данных", p.Proto, p.PayloadLen)
	}
	return p.Proto
}
