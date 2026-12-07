//go:build darwin

package collector

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/netip"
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
	capSnaplen      = 2048 // сколько байт пакета читаем (чтобы найти имя сайта в TLS)
	capPerFlow      = 200 // последних пакетов на одно соединение
	capMaxFlows     = 400 // соединений в памяти
	capHexBytes     = 256 // сколько байт показываем в hex
	capLocalRefresh = 10 * time.Second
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
}

type capture struct {
	mu         sync.Mutex
	started    bool
	enabled    bool
	err        string
	since      time.Time
	interfaces []string
	flows      map[flowKey]*flow
	local      map[netip.Addr]bool
	localAt    time.Time
	nextID     uint64
}

var cap0 = &capture{flows: map[flowKey]*flow{}}

const packetsSupported = true

// StartCapture запускает захват на всех активных интерфейсах с адресами.
func StartCapture() {
	c := cap0
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return
	}
	c.started = true
	c.since = time.Now()
	c.mu.Unlock()

	devs, err := pcap.FindAllDevs()
	if err != nil {
		c.setErr(err)
		return
	}
	var lastErr error
	for _, d := range devs {
		if len(d.Addresses) == 0 {
			continue // без адресов интерфейс нам не интересен
		}
		h, err := pcap.OpenLive(d.Name, capSnaplen, false, 200*time.Millisecond)
		if err != nil {
			lastErr = err
			continue
		}
		c.mu.Lock()
		c.enabled = true
		c.interfaces = append(c.interfaces, d.Name)
		c.mu.Unlock()
		go c.loop(d.Name, h)
	}
	if lastErr != nil {
		c.mu.Lock()
		if !c.enabled {
			c.err = lastErr.Error()
		}
		c.mu.Unlock()
	}
	if c.enabled {
		log.Printf("захват пакетов включён: %s", strings.Join(c.interfaces, ", "))
	} else {
		log.Printf("захват пакетов недоступен: %s (запустите агента через sudo)", c.err)
	}
}

func (c *capture) setErr(err error) {
	c.mu.Lock()
	c.err = err.Error()
	c.mu.Unlock()
}

func (c *capture) loop(iface string, h *pcap.Handle) {
	defer h.Close()
	src := gopacket.NewPacketSource(h, h.LinkType())
	src.NoCopy = true
	for pkt := range src.Packets() {
		c.handle(iface, pkt)
	}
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

func (c *capture) handle(iface string, pkt gopacket.Packet) {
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

	c.mu.Lock()
	defer c.mu.Unlock()
	local := c.localAddrs()
	outKey := flowKey{proto, src, dst, sport, dport}
	inKey := flowKey{proto, dst, src, dport, sport}
	isOut, isIn := local[src], local[dst]
	if !isOut && !isIn {
		return // чужой или широковещательный пакет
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
	res := PacketsResult{Supported: true, Enabled: c.enabled, Error: c.err, Interfaces: c.interfaces, Since: c.since, Packets: []PacketInfo{}}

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
