package wire

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// Типы канального уровня (LINKTYPE_* из формата pcap).
const (
	LinkNull     = 0   // loopback BSD/macOS: 4 байта семейства в порядке байтов хоста
	LinkEthernet = 1   // Ethernet и Wi-Fi на macOS
	LinkRawBSD   = 12  // DLT_RAW на macOS/BSD при живом захвате
	LinkRaw      = 101 // голый IP
	LinkLoop     = 108 // loopback OpenBSD: семейство в сетевом порядке
	LinkLinuxSLL = 113 // Linux «any»
	LinkIPv4     = 228
	LinkIPv6     = 229
	LinkPktap    = 258 // macOS: перед кадром заголовок с программой и PID
)

// Пределы разбора: защищают от пакетов, собранных так, чтобы разборщик
// зациклился или съел всю память.
const (
	maxDepth      = 4    // вложенность туннелей (IP в IP и т.п.)
	maxNodes      = 4000 // строк в дереве одного пакета
	maxFieldVals  = 256  // значений одного поля в одном пакете
	maxTextLen    = 512  // длина строки, которую показываем
	maxIPv6Ext    = 8    // заголовков расширения IPv6 подряд
	maxVLANs      = 2
	maxTLSRecords = 16
)

// NetKey это адреса и порты пакета: по ним строятся разговоры и потоки.
type NetKey struct {
	Src, Dst     netip.Addr
	L4           uint8 // 6 TCP, 17 UDP, 0 нет
	SPort, DPort uint16
}

// TCPInfo нужен для «Follow TCP stream».
type TCPInfo struct {
	OK             bool
	Seq            uint32
	SYN, ACK       bool
	FIN, RST       bool
	PayOff, PayLen int
}

// Result это итог разбора одного кадра.
type Result struct {
	Tree      []*Node  `json:"tree,omitempty"`
	Protos    []string `json:"protos"`
	Proto     string   `json:"proto"`
	Info      string   `json:"info"`
	Src       string   `json:"src"`
	Dst       string   `json:"dst"`
	Class     string   `json:"cls"`
	Proc      string   `json:"proc,omitempty"` // программа из PKTAP
	Malformed bool     `json:"malformed,omitempty"`

	Net    NetKey  `json:"-"`
	TCP    TCPInfo `json:"-"`
	UDPPay [2]int  `json:"-"` // смещение и длина данных UDP
	fields map[string][]val
	info   []string
	flags  map[string]bool // признаки для цвета строки
}

// Ctx это то, что знает о кадре сессия, но не сам кадр.
type Ctx struct {
	Stream int     // номер TCP- или UDP-потока, -1 если нет
	Rel    float64 // секунды от первого пакета
}

type dis struct {
	b     []byte
	f     *Frame
	r     *Result
	tree  bool
	want  map[string]bool // какие поля собирать; nil — никакие
	all   bool            // собирать все поля
	nodes int
	depth int
	ctx   Ctx
}

// Dissect разбирает кадр. tree: строить дерево для показа. want: какие поля
// нужны фильтру (nil — не нужны, пустая карта с ключом "*" — все).
func Dissect(f *Frame, ctx Ctx, tree bool, want map[string]bool) (r *Result) {
	r = &Result{Class: "other", flags: map[string]bool{}}
	d := &dis{b: f.Data, f: f, r: r, tree: tree, want: want, ctx: ctx}
	if want != nil {
		r.fields = map[string][]val{}
		d.all = want["*"]
	}
	defer func() {
		// Последняя линия обороны: ошибка в разборщике не должна ронять агента.
		if e := recover(); e != nil {
			r.Malformed = true
			r.Tree = append(r.Tree, &Node{Label: "Ошибка разбора", Value: printable([]byte(fmt.Sprint(e)), 200), Warn: true, Off: 0, Len: len(f.Data)})
		}
		d.finish()
	}()

	fr := d.proto("frame", "Кадр "+itoa(f.No), 0, len(f.Data))
	d.add(fr, "Интерфейс", "frame.interface_name", 0, 0, strVal(f.Iface), "")
	d.add(fr, "Время", "", 0, 0, val{}, f.Time.Format("2006-01-02 15:04:05.000000"))
	d.add(fr, "С начала захвата", "frame.time_relative", 0, 0, val{s: fmt.Sprintf("%.6f", ctx.Rel)}, fmt.Sprintf("%.6f с", ctx.Rel))
	d.add(fr, "Номер", "frame.number", 0, 0, numVal(uint64(f.No)), "")
	d.add(fr, "Длина на проводе", "frame.len", 0, 0, numVal(uint64(f.OrigLen)), itoa(f.OrigLen)+" байт")
	d.add(fr, "Захвачено", "frame.cap_len", 0, 0, numVal(uint64(len(f.Data))), itoa(len(f.Data))+" байт")
	if len(f.Data) < f.OrigLen {
		d.note(fr, "Кадр обрезан при захвате", "сохранены не все байты (snaplen)", 0, 0)
	}

	switch f.Link {
	case LinkEthernet:
		d.ethernet(0)
	case LinkNull, LinkLoop:
		d.loopback(0, f.Link == LinkLoop)
	case LinkRaw, LinkRawBSD, LinkIPv4, LinkIPv6:
		d.rawIP(0, len(d.b))
	case LinkLinuxSLL:
		d.sll(0)
	case LinkPktap:
		d.pktap(0)
	default:
		d.data(0, len(d.b))
		d.infof("Тип кадра %d не поддерживается", f.Link)
	}
	return r
}

// finish заполняет то, что известно только после разбора всех уровней.
func (d *dis) finish() {
	r := d.r
	if len(r.Tree) > 0 && r.Tree[0].Label != "Ошибка разбора" {
		d.addTo(r.Tree[0], &Node{Label: "Протоколы в кадре", Value: strings.Join(r.Protos, ":"), Field: "frame.protocols", Raw: quoteFilter(strings.Join(r.Protos, ":"))})
	}
	if d.want != nil {
		d.set("frame.protocols", strVal(strings.Join(r.Protos, ":")))
	}
	r.Info = strings.Join(r.info, ", ")
	if r.Info == "" {
		r.Info = r.Proto
	}
	if r.Malformed {
		r.Info += " [пакет повреждён]"
		if d.want != nil {
			d.set("_ws.malformed", numVal(1))
		}
	}
	switch top := r.Proto; {
	case r.Malformed || r.flags["rst"] || r.flags["icmperr"]:
		r.Class = "bad"
	case r.flags["syn"] || r.flags["fin"]:
		r.Class = "syn"
	case top == "DNS" || top == "MDNS" || top == "LLMNR":
		r.Class = "dns"
	case top == "HTTP" || top == "SSDP":
		r.Class = "http"
	case top == "TLS" || top == "QUIC":
		r.Class = "tls"
	case top == "ARP":
		r.Class = "arp"
	case top == "ICMP" || top == "ICMPv6" || top == "IGMP":
		r.Class = "icmp"
	case r.Net.L4 == 17:
		r.Class = "udp"
	case r.Net.L4 == 6:
		r.Class = "tcp"
	}
}

// ---------- построение дерева и полей ----------

var protoColumn = map[string]string{
	"eth": "Ethernet", "null": "Loopback", "sll": "Linux SLL", "arp": "ARP", "ip": "IPv4", "ipv6": "IPv6",
	"icmp": "ICMP", "icmpv6": "ICMPv6", "igmp": "IGMP", "tcp": "TCP", "udp": "UDP", "dns": "DNS", "mdns": "MDNS",
	"llmnr": "LLMNR", "http": "HTTP", "ssdp": "SSDP", "tls": "TLS", "dhcp": "DHCP", "ntp": "NTP", "quic": "QUIC",
	"esp": "ESP", "gre": "GRE",
}

// proto открывает новый уровень (протокол) в дереве.
func (d *dis) proto(field, label string, off, n int) *Node {
	r := d.r
	r.Protos = append(r.Protos, field)
	if c, ok := protoColumn[field]; ok {
		r.Proto = c
	}
	if d.want != nil && (d.all || d.want[field]) {
		r.fields[field] = append(r.fields[field], val{})
	}
	if !d.tree || d.nodes >= maxNodes {
		return nil
	}
	d.nodes++
	nd := &Node{Label: label, Field: field, Off: off, Len: max(n, 0)}
	r.Tree = append(r.Tree, nd)
	return nd
}

func (d *dis) set(field string, v val) {
	if d.want == nil || !(d.all || d.want[field]) {
		return
	}
	if vs := d.r.fields[field]; len(vs) < maxFieldVals {
		d.r.fields[field] = append(vs, v)
	}
}

// add добавляет поле: в дерево (если p не nil) и в значения для фильтра.
// show это как значение выглядит на странице; пусто — как v.
func (d *dis) add(p *Node, label, field string, off, n int, v val, show string) *Node {
	if field != "" {
		d.set(field, v)
	}
	if show == "" {
		show = v.s
	}
	nd := &Node{Label: label, Value: show, Field: field, Off: off, Len: max(n, 0)}
	if field != "" {
		nd.Raw = quoteFilter(v.s)
	}
	return d.addTo(p, nd)
}

func (d *dis) addTo(p *Node, nd *Node) *Node {
	if p == nil || !d.tree || d.nodes >= maxNodes {
		return nil
	}
	d.nodes++
	p.Kids = append(p.Kids, nd)
	return nd
}

// note добавляет строку без поля фильтра.
func (d *dis) note(p *Node, label, show string, off, n int) *Node {
	return d.addTo(p, &Node{Label: label, Value: show, Off: off, Len: max(n, 0)})
}

// bad отмечает повреждённый пакет: как [Malformed Packet] в Wireshark.
func (d *dis) bad(p *Node, msg string, off, n int) {
	d.r.Malformed = true
	nd := &Node{Label: "Пакет повреждён", Value: msg, Off: off, Len: max(n, 0), Warn: true}
	if p == nil && d.tree && d.nodes < maxNodes && len(d.r.Tree) > 0 {
		p = d.r.Tree[len(d.r.Tree)-1]
	}
	d.addTo(p, nd)
}

func (d *dis) infof(format string, a ...any) {
	s := format
	if len(a) > 0 {
		s = fmt.Sprintf(format, a...)
	}
	d.r.info = append(d.r.info, s)
}

// setInfo заменяет описание: верхний уровень знает о пакете больше.
func (d *dis) setInfo(s string) { d.r.info = []string{s} }

func (d *dis) end(nd *Node, off, end int) {
	if nd != nil {
		nd.Len = max(end-off, 0)
	}
}

func (d *dis) u16(off int) uint16 { return binary.BigEndian.Uint16(d.b[off:]) }
func (d *dis) u32(off int) uint32 { return binary.BigEndian.Uint32(d.b[off:]) }

// ---------- канальный уровень ----------

var etherTypes = map[uint16]string{
	0x0800: "IPv4", 0x86dd: "IPv6", 0x0806: "ARP", 0x8100: "802.1Q VLAN", 0x88a8: "802.1ad",
	0x888e: "EAPOL (вход в Wi-Fi)", 0x88cc: "LLDP", 0x8863: "PPPoE Discovery", 0x8864: "PPPoE Session", 0x893a: "IEEE 1905",
}

func etherTypeName(t uint16) string {
	if n, ok := etherTypes[t]; ok {
		return n + " (" + hex16(t) + ")"
	}
	return hex16(t)
}

func (d *dis) ethernet(off int) {
	if len(d.b)-off < 14 {
		d.proto("eth", "Ethernet", off, len(d.b)-off)
		d.bad(nil, "короче заголовка Ethernet (14 байт)", off, len(d.b)-off)
		return
	}
	dst, src := d.b[off:off+6], d.b[off+6:off+12]
	nd := d.proto("eth", "Ethernet II", off, 14)
	ds, ss := macString(dst), macString(src)
	if nd != nil {
		nd.Value = "от " + ss + " к " + ds
	}
	d.add(nd, "Получатель", "eth.dst", off, 6, strVal(ds), ds+macKind(dst))
	d.add(nd, "Отправитель", "eth.src", off+6, 6, strVal(ss), "")
	d.set("eth.addr", strVal(ds))
	d.set("eth.addr", strVal(ss))
	d.r.Src, d.r.Dst = ss, ds
	typ := d.u16(off + 12)
	d.add(nd, "Тип", "eth.type", off+12, 2, numVal(uint64(typ)), etherTypeName(typ))
	off += 14
	for i := 0; (typ == 0x8100 || typ == 0x88a8) && i < maxVLANs; i++ {
		if len(d.b)-off < 4 {
			d.bad(nd, "обрезанный тег VLAN", off, len(d.b)-off)
			return
		}
		tci := d.u16(off)
		vn := d.proto("vlan", "802.1Q VLAN", off, 4)
		d.add(vn, "VLAN ID", "vlan.id", off, 2, numVal(uint64(tci&0x0fff)), "")
		d.add(vn, "Приоритет", "vlan.priority", off, 1, numVal(uint64(tci>>13)), "")
		typ = d.u16(off + 2)
		d.add(vn, "Тип", "vlan.etype", off+2, 2, numVal(uint64(typ)), etherTypeName(typ))
		off += 4
	}
	d.etherPayload(typ, off, len(d.b))
}

// macKind поясняет особые адреса получателя.
func macKind(m []byte) string {
	switch {
	case len(m) == 6 && m[0] == 0xff && m[1] == 0xff && m[2] == 0xff && m[3] == 0xff && m[4] == 0xff && m[5] == 0xff:
		return " (широковещательный: всем в сети)"
	case len(m) > 0 && m[0]&1 == 1:
		return " (групповой)"
	}
	return ""
}

func (d *dis) etherPayload(typ uint16, off, end int) {
	switch typ {
	case 0x0800:
		d.ipv4(off, end)
	case 0x86dd:
		d.ipv6(off, end)
	case 0x0806:
		d.arp(off, end)
	default:
		d.data(off, end)
		d.infof("Ethertype %s", etherTypeName(typ))
	}
}

func (d *dis) loopback(off int, bigEndian bool) {
	if len(d.b)-off < 4 {
		d.proto("null", "Loopback", off, len(d.b)-off)
		d.bad(nil, "короче заголовка loopback (4 байта)", off, len(d.b)-off)
		return
	}
	fam := binary.LittleEndian.Uint32(d.b[off:])
	if bigEndian || fam > 0xffff {
		fam = binary.BigEndian.Uint32(d.b[off:])
	}
	nd := d.proto("null", "Loopback (внутри компьютера)", off, 4)
	name := map[uint32]string{2: "IPv4", 24: "IPv6", 28: "IPv6", 30: "IPv6"}[fam]
	d.add(nd, "Семейство", "null.family", off, 4, numVal(uint64(fam)), strings.TrimSpace(name+" ("+utoa(uint64(fam))+")"))
	switch name {
	case "IPv4":
		d.ipv4(off+4, len(d.b))
	case "IPv6":
		d.ipv6(off+4, len(d.b))
	default:
		d.data(off+4, len(d.b))
	}
}

func (d *dis) sll(off int) {
	if len(d.b)-off < 16 {
		d.proto("sll", "Linux cooked capture", off, len(d.b)-off)
		d.bad(nil, "короче заголовка SLL (16 байт)", off, len(d.b)-off)
		return
	}
	nd := d.proto("sll", "Linux cooked capture", off, 16)
	alen := min(int(d.u16(off+4)), 8)
	addr := macString(d.b[off+6 : off+6+alen])
	d.add(nd, "Адрес отправителя", "sll.src.eth", off+6, alen, strVal(addr), "")
	d.r.Src = addr
	typ := d.u16(off + 14)
	d.add(nd, "Протокол", "sll.etype", off+14, 2, numVal(uint64(typ)), etherTypeName(typ))
	d.etherPayload(typ, off+16, len(d.b))
}

func (d *dis) rawIP(off, end int) {
	if end-off < 1 {
		d.bad(nil, "пустой пакет", off, 0)
		return
	}
	switch d.b[off] >> 4 {
	case 4:
		d.ipv4(off, end)
	case 6:
		d.ipv6(off, end)
	default:
		d.data(off, end)
	}
}

// cstring читает строку C фиксированной длины.
func cstring(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return printable(b, len(b))
}

// pktap: заголовок, который macOS добавляет к пакету (tcpdump -k). В нём
// имя карты, PID и имя программы. Числа в порядке байтов хоста.
func (d *dis) pktap(off int) {
	b := d.b
	le := binary.LittleEndian
	if len(b)-off < 12 {
		d.proto("pktap", "PKTAP (какая программа)", off, len(b)-off)
		d.bad(nil, "короче заголовка PKTAP", off, len(b)-off)
		return
	}
	hl := int(le.Uint32(b[off:]))
	if hl < 12 || hl > len(b)-off {
		d.proto("pktap", "PKTAP (какая программа)", off, len(b)-off)
		d.bad(nil, "неверная длина заголовка PKTAP", off, 4)
		return
	}
	nd := d.proto("pktap", "PKTAP (какая программа)", off, hl)
	d.add(nd, "Длина заголовка", "pktap.hdrlen", off, 4, numVal(uint64(hl)), itoa(hl)+" байт")
	dlt := int(le.Uint32(b[off+8:]))
	d.add(nd, "Тип кадра", "pktap.dlt", off+8, 4, numVal(uint64(dlt)), "")
	if hl >= 36 {
		d.add(nd, "Интерфейс", "pktap.ifname", off+12, 24, strVal(cstring(b[off+12:off+36])), "")
	}
	if hl >= 73 {
		pid := int32(le.Uint32(b[off+52:]))
		comm := cstring(b[off+56 : off+73])
		d.add(nd, "PID", "pktap.pid", off+52, 4, numVal(uint64(max(pid, 0))), "")
		d.add(nd, "Программа", "pktap.cmdname", off+56, 17, strVal(comm), "")
		if comm != "" || pid > 0 {
			d.r.Proc = comm
			if pid > 0 {
				d.r.Proc += " (" + itoa(int(pid)) + ")"
			}
			if nd != nil {
				nd.Value = d.r.Proc
			}
		}
	}
	if hl >= 105 {
		epid := int32(le.Uint32(b[off+84:]))
		if ecomm := cstring(b[off+88 : off+105]); epid > 0 && ecomm != "" {
			d.add(nd, "PID по чьей просьбе", "pktap.epid", off+84, 4, numVal(uint64(epid)), "")
			d.add(nd, "Программа по чьей просьбе", "pktap.ecmdname", off+88, 17, strVal(ecomm), "")
		}
	}
	switch NormalizeLink(dlt) {
	case LinkEthernet:
		d.ethernet(off + hl)
	case LinkNull:
		d.loopback(off+hl, false)
	case LinkRaw:
		d.rawIP(off+hl, len(b))
	default:
		d.data(off+hl, len(b))
	}
}

// ---------- ARP ----------

func (d *dis) arp(off, end int) {
	nd := d.proto("arp", "ARP (кто какой MAC-адрес имеет)", off, end-off)
	if end-off < 8 {
		d.bad(nd, "короче заголовка ARP (8 байт)", off, end-off)
		return
	}
	htype, ptype := d.u16(off), d.u16(off+2)
	hl, pl := int(d.b[off+4]), int(d.b[off+5])
	op := d.u16(off + 6)
	d.add(nd, "Тип оборудования", "arp.hw.type", off, 2, numVal(uint64(htype)), "")
	d.add(nd, "Тип протокола", "arp.proto.type", off+2, 2, numVal(uint64(ptype)), etherTypeName(ptype))
	d.add(nd, "Длина адреса оборудования", "arp.hw.size", off+4, 1, numVal(uint64(hl)), "")
	d.add(nd, "Длина адреса протокола", "arp.proto.size", off+5, 1, numVal(uint64(pl)), "")
	opName := map[uint16]string{1: "запрос", 2: "ответ"}[op]
	d.add(nd, "Операция", "arp.opcode", off+6, 2, numVal(uint64(op)), strings.TrimSpace(opName+" ("+utoa(uint64(op))+")"))
	need := 8 + 2*(hl+pl)
	if end-off < need {
		d.bad(nd, "адреса не помещаются в пакет", off+8, end-off-8)
		return
	}
	d.end(nd, off, off+need)
	p := off + 8
	sha, spa := d.b[p:p+hl], d.b[p+hl:p+hl+pl]
	p += hl + pl
	tha, tpa := d.b[p:p+hl], d.b[p+hl:p+hl+pl]
	addrStr := func(b []byte) (string, val) {
		if a, ok := netip.AddrFromSlice(b); ok && (len(b) == 4 || len(b) == 16) {
			return a.String(), ipVal(a)
		}
		return macString(b), strVal(macString(b))
	}
	ssha, sspa, stha, stpa := macString(sha), "", macString(tha), ""
	d.add(nd, "MAC отправителя", "arp.src.hw_mac", off+8, hl, strVal(ssha), "")
	sspa, v := addrStr(spa)
	d.add(nd, "IP отправителя", "arp.src.proto_ipv4", off+8+hl, pl, v, "")
	d.add(nd, "MAC получателя", "arp.dst.hw_mac", p, hl, strVal(stha), "")
	stpa, v = addrStr(tpa)
	d.add(nd, "IP получателя", "arp.dst.proto_ipv4", p+hl, pl, v, "")
	switch {
	case op == 1 && sspa == stpa:
		d.infof("ARP-объявление: %s находится у %s", sspa, ssha)
	case op == 1:
		d.infof("Кто имеет %s? Ответьте %s", stpa, sspa)
	case op == 2:
		d.infof("%s находится у %s", sspa, ssha)
	default:
		d.infof("ARP, операция %d", op)
	}
}

// ---------- IPv4 и IPv6 ----------

var ipProtos = map[uint8]string{
	1: "ICMP", 2: "IGMP", 4: "IPv4 в IPv4", 6: "TCP", 17: "UDP", 41: "IPv6 в IPv4", 47: "GRE", 50: "ESP", 51: "AH",
	58: "ICMPv6", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP",
}

func ipProtoName(p uint8) string {
	if n, ok := ipProtos[p]; ok {
		return n + " (" + utoa(uint64(p)) + ")"
	}
	return utoa(uint64(p))
}

func (d *dis) ipv4(off, end int) {
	d.depth++
	defer func() { d.depth-- }()
	if d.depth > maxDepth {
		d.bad(nil, "слишком глубокая вложенность туннелей", off, end-off)
		return
	}
	nd := d.proto("ip", "IPv4 (сетевой уровень)", off, end-off)
	if end-off < 20 {
		d.bad(nd, "короче заголовка IPv4 (20 байт)", off, end-off)
		return
	}
	b := d.b
	ver, ihl := b[off]>>4, int(b[off]&0x0f)*4
	d.add(nd, "Версия", "ip.version", off, 1, numVal(uint64(ver)), "")
	if ver != 4 {
		d.bad(nd, "версия не 4", off, 1)
		return
	}
	d.add(nd, "Длина заголовка", "ip.hdr_len", off, 1, numVal(uint64(ihl)), itoa(ihl)+" байт")
	if ihl < 20 || ihl > end-off {
		d.bad(nd, "неверная длина заголовка", off, 1)
		return
	}
	tos := b[off+1]
	d.add(nd, "DSCP (приоритет)", "ip.dsfield.dscp", off+1, 1, numVal(uint64(tos>>2)), "")
	d.add(nd, "ECN", "ip.dsfield.ecn", off+1, 1, numVal(uint64(tos&3)), "")
	total := int(d.u16(off + 2))
	d.add(nd, "Общая длина", "ip.len", off+2, 2, numVal(uint64(total)), itoa(total)+" байт")
	switch {
	case total < ihl:
		if total != 0 { // 0 бывает при TSO: длину проставит сетевая карта
			d.bad(nd, "общая длина меньше заголовка", off+2, 2)
			return
		}
	case off+total < end:
		end = off + total // дальше выравнивание Ethernet
	}
	d.end(nd, off, end)
	d.add(nd, "Идентификатор", "ip.id", off+4, 2, numVal(uint64(d.u16(off+4))), hex16(d.u16(off+4)))
	ff := d.u16(off + 6)
	df, mf, frag := ff&0x4000 != 0, ff&0x2000 != 0, int(ff&0x1fff)*8
	fl := d.add(nd, "Флаги", "ip.flags", off+6, 1, numVal(uint64(ff>>13)), hex8(uint8(ff>>13)))
	d.add(fl, "Не дробить (DF)", "ip.flags.df", off+6, 1, boolVal(df), yesNo(df))
	d.add(fl, "Будут ещё фрагменты (MF)", "ip.flags.mf", off+6, 1, boolVal(mf), yesNo(mf))
	d.add(nd, "Смещение фрагмента", "ip.frag_offset", off+6, 2, numVal(uint64(frag)), "")
	d.add(nd, "TTL", "ip.ttl", off+8, 1, numVal(uint64(b[off+8])), utoa(uint64(b[off+8]))+" (сколько маршрутизаторов пакет ещё может пройти)")
	proto := b[off+9]
	d.add(nd, "Протокол", "ip.proto", off+9, 1, numVal(uint64(proto)), ipProtoName(proto))
	d.add(nd, "Контрольная сумма", "ip.checksum", off+10, 2, numVal(uint64(d.u16(off+10))), hex16(d.u16(off+10))+" (не проверяется)")
	src, _ := netip.AddrFromSlice(b[off+12 : off+16])
	dst, _ := netip.AddrFromSlice(b[off+16 : off+20])
	d.add(nd, "Отправитель", "ip.src", off+12, 4, ipVal(src), "")
	d.add(nd, "Получатель", "ip.dst", off+16, 4, ipVal(dst), "")
	d.set("ip.addr", ipVal(src))
	d.set("ip.addr", ipVal(dst))
	if nd != nil {
		nd.Value = "от " + src.String() + " к " + dst.String()
	}
	if ihl > 20 {
		d.note(nd, "Опции", itoa(ihl-20)+" байт", off+20, ihl-20)
	}
	if d.depth == 1 {
		d.r.Src, d.r.Dst = src.String(), dst.String()
		d.r.Net = NetKey{Src: src, Dst: dst}
	}
	if frag > 0 {
		d.infof("Фрагмент IP (смещение %d, протокол %s)", frag, ipProtoName(proto))
		d.data(off+ihl, end)
		return
	}
	if mf {
		d.note(nd, "Первый фрагмент", "остальные части придут следующими пакетами", off+6, 2)
	}
	d.ipPayload(proto, off+ihl, end, nd)
}

func yesNo(b bool) string {
	if b {
		return "да"
	}
	return "нет"
}

func (d *dis) ipPayload(proto uint8, off, end int, parent *Node) {
	switch proto {
	case 1:
		d.icmp(off, end)
	case 6:
		d.tcp(off, end)
	case 17:
		d.udp(off, end)
	case 58:
		d.icmpv6(off, end)
	case 4:
		d.ipv4(off, end)
	case 41:
		d.ipv6(off, end)
	case 2:
		d.igmp(off, end)
	case 50:
		nd := d.proto("esp", "ESP (IPsec, зашифровано)", off, end-off)
		if end-off >= 8 {
			d.add(nd, "SPI", "esp.spi", off, 4, numVal(uint64(d.u32(off))), hex32(d.u32(off)))
			d.add(nd, "Номер", "esp.sequence", off+4, 4, numVal(uint64(d.u32(off+4))), "")
		}
		d.infof("ESP (VPN IPsec)")
	default:
		d.data(off, end)
		d.infof("IP, протокол %s", ipProtoName(proto))
	}
}

func (d *dis) ipv6(off, end int) {
	d.depth++
	defer func() { d.depth-- }()
	if d.depth > maxDepth {
		d.bad(nil, "слишком глубокая вложенность туннелей", off, end-off)
		return
	}
	nd := d.proto("ipv6", "IPv6 (сетевой уровень)", off, end-off)
	if end-off < 40 {
		d.bad(nd, "короче заголовка IPv6 (40 байт)", off, end-off)
		return
	}
	b := d.b
	vtf := d.u32(off)
	if vtf>>28 != 6 {
		d.bad(nd, "версия не 6", off, 1)
		return
	}
	d.add(nd, "Версия", "ipv6.version", off, 1, numVal(6), "")
	d.add(nd, "Класс трафика", "ipv6.tclass", off, 2, numVal(uint64(vtf>>20&0xff)), hex8(uint8(vtf>>20)))
	d.add(nd, "Метка потока", "ipv6.flow", off+1, 3, numVal(uint64(vtf&0xfffff)), "")
	plen := int(d.u16(off + 4))
	d.add(nd, "Длина данных", "ipv6.plen", off+4, 2, numVal(uint64(plen)), itoa(plen)+" байт")
	if plen > 0 && off+40+plen < end {
		end = off + 40 + plen
	}
	d.end(nd, off, end)
	next := b[off+6]
	d.add(nd, "Следующий заголовок", "ipv6.nxt", off+6, 1, numVal(uint64(next)), ipProtoName(next))
	d.add(nd, "Hop limit", "ipv6.hlim", off+7, 1, numVal(uint64(b[off+7])), "")
	src, _ := netip.AddrFromSlice(b[off+8 : off+24])
	dst, _ := netip.AddrFromSlice(b[off+24 : off+40])
	d.add(nd, "Отправитель", "ipv6.src", off+8, 16, ipVal(src), "")
	d.add(nd, "Получатель", "ipv6.dst", off+24, 16, ipVal(dst), "")
	d.set("ipv6.addr", ipVal(src))
	d.set("ipv6.addr", ipVal(dst))
	if nd != nil {
		nd.Value = "от " + src.String() + " к " + dst.String()
	}
	if d.depth == 1 {
		d.r.Src, d.r.Dst = src.String(), dst.String()
		d.r.Net = NetKey{Src: src, Dst: dst}
	}
	p := off + 40
	for i := 0; ; i++ {
		switch next {
		case 0, 43, 60, 44, 51:
		default:
			d.ipPayload(next, p, end, nd)
			return
		}
		if i >= maxIPv6Ext {
			d.bad(nd, "слишком много заголовков расширения", p, end-p)
			return
		}
		if end-p < 8 {
			d.bad(nd, "обрезанный заголовок расширения", p, end-p)
			return
		}
		l := (int(b[p+1]) + 1) * 8
		name := map[uint8]string{0: "Hop-by-Hop", 43: "Маршрутизация", 60: "Опции получателя", 44: "Фрагмент", 51: "AH"}[next]
		if next == 44 {
			l = 8
		} else if next == 51 {
			l = (int(b[p+1]) + 2) * 4
		}
		if l > end-p {
			d.bad(nd, "заголовок расширения длиннее пакета", p, end-p)
			return
		}
		d.note(nd, "Заголовок расширения", name+", "+itoa(l)+" байт", p, l)
		if next == 44 {
			fo := int(d.u16(p+2)>>3) * 8
			d.add(nd, "Смещение фрагмента", "ipv6.fragment.offset", p+2, 2, numVal(uint64(fo)), "")
			if fo > 0 {
				d.infof("Фрагмент IPv6 (смещение %d)", fo)
				d.data(p+8, end)
				return
			}
		}
		next = b[p]
		p += l
	}
}

// ---------- ICMP ----------

var icmpTypes = map[uint8]string{
	0: "Эхо-ответ (ping)", 3: "Получатель недоступен", 4: "Притормозите (source quench)", 5: "Перенаправление",
	8: "Эхо-запрос (ping)", 9: "Объявление маршрутизатора", 10: "Поиск маршрутизатора", 11: "Время жизни истекло", 12: "Ошибка в заголовке",
	13: "Запрос времени", 14: "Ответ со временем",
}

var icmpUnreach = map[uint8]string{
	0: "сеть недоступна", 1: "узел недоступен", 2: "протокол недоступен", 3: "порт недоступен", 4: "нужно дробить, но стоит DF",
	9: "сеть запрещена администратором", 10: "узел запрещён администратором", 13: "запрещено фильтром",
}

func (d *dis) icmp(off, end int) {
	nd := d.proto("icmp", "ICMP (служебные сообщения)", off, end-off)
	if end-off < 4 {
		d.bad(nd, "короче заголовка ICMP (4 байта)", off, end-off)
		return
	}
	typ, code := d.b[off], d.b[off+1]
	name := icmpTypes[typ]
	if name == "" {
		name = "Тип " + utoa(uint64(typ))
	}
	d.add(nd, "Тип", "icmp.type", off, 1, numVal(uint64(typ)), name+" ("+utoa(uint64(typ))+")")
	codeShow := utoa(uint64(code))
	if typ == 3 && icmpUnreach[code] != "" {
		codeShow = icmpUnreach[code] + " (" + codeShow + ")"
	}
	d.add(nd, "Код", "icmp.code", off+1, 1, numVal(uint64(code)), codeShow)
	d.add(nd, "Контрольная сумма", "icmp.checksum", off+2, 2, numVal(uint64(d.u16(off+2))), hex16(d.u16(off+2)))
	info := name
	switch typ {
	case 0, 8, 13, 14:
		if end-off >= 8 {
			id, seq := d.u16(off+4), d.u16(off+6)
			d.add(nd, "Идентификатор", "icmp.ident", off+4, 2, numVal(uint64(id)), hex16(id))
			d.add(nd, "Номер", "icmp.seq", off+6, 2, numVal(uint64(seq)), "")
			info += fmt.Sprintf(" id=%s, seq=%d", hex16(id), seq)
			if end-off > 8 {
				d.data(off+8, end)
			}
		}
	case 3, 11, 12, 4, 5:
		d.r.flags["icmperr"] = typ == 3 || typ == 11
		if typ == 3 && icmpUnreach[code] != "" {
			info += ": " + icmpUnreach[code]
		}
		d.embeddedIP(nd, off+8, end)
	}
	d.infof("%s", info)
}

// embeddedIP показывает заголовок пакета, на который пришла ошибка ICMP.
// Не разбираем его как обычный пакет, чтобы не путать столбцы и потоки.
func (d *dis) embeddedIP(p *Node, off, end int) {
	if end-off < 20 || d.b[off]>>4 != 4 {
		if end-off >= 40 && d.b[off]>>4 == 6 {
			src, _ := netip.AddrFromSlice(d.b[off+8 : off+24])
			dst, _ := netip.AddrFromSlice(d.b[off+24 : off+40])
			d.note(p, "Исходный пакет", src.String()+" → "+dst.String()+", "+ipProtoName(d.b[off+6]), off, end-off)
		}
		return
	}
	src, _ := netip.AddrFromSlice(d.b[off+12 : off+16])
	dst, _ := netip.AddrFromSlice(d.b[off+16 : off+20])
	s := src.String() + " → " + dst.String() + ", " + ipProtoName(d.b[off+9])
	if ihl := int(d.b[off]&0x0f) * 4; ihl >= 20 && end-off >= ihl+4 && (d.b[off+9] == 6 || d.b[off+9] == 17) {
		s += fmt.Sprintf(", порты %d → %d", d.u16(off+ihl), d.u16(off+ihl+2))
	}
	d.note(p, "Исходный пакет", s, off, end-off)
}

var icmp6Types = map[uint8]string{
	1: "Получатель недоступен", 2: "Пакет слишком большой", 3: "Время жизни истекло", 4: "Ошибка в заголовке",
	128: "Эхо-запрос (ping)", 129: "Эхо-ответ (ping)", 130: "Запрос групп (MLD)", 131: "Отчёт о группе (MLD)",
	133: "Поиск маршрутизатора", 134: "Объявление маршрутизатора", 135: "Поиск соседа", 136: "Объявление соседа",
	137: "Перенаправление", 143: "Отчёт о группах (MLDv2)",
}

func (d *dis) icmpv6(off, end int) {
	nd := d.proto("icmpv6", "ICMPv6 (служебные сообщения)", off, end-off)
	if end-off < 4 {
		d.bad(nd, "короче заголовка ICMPv6 (4 байта)", off, end-off)
		return
	}
	typ, code := d.b[off], d.b[off+1]
	name := icmp6Types[typ]
	if name == "" {
		name = "Тип " + utoa(uint64(typ))
	}
	d.add(nd, "Тип", "icmpv6.type", off, 1, numVal(uint64(typ)), name+" ("+utoa(uint64(typ))+")")
	d.add(nd, "Код", "icmpv6.code", off+1, 1, numVal(uint64(code)), "")
	d.add(nd, "Контрольная сумма", "icmpv6.checksum", off+2, 2, numVal(uint64(d.u16(off+2))), hex16(d.u16(off+2)))
	info := name
	switch typ {
	case 128, 129:
		if end-off >= 8 {
			id, seq := d.u16(off+4), d.u16(off+6)
			d.add(nd, "Идентификатор", "icmpv6.echo.identifier", off+4, 2, numVal(uint64(id)), hex16(id))
			d.add(nd, "Номер", "icmpv6.echo.sequence_number", off+6, 2, numVal(uint64(seq)), "")
			info += fmt.Sprintf(" id=%s, seq=%d", hex16(id), seq)
		}
	case 135, 136:
		if end-off >= 24 {
			t, _ := netip.AddrFromSlice(d.b[off+8 : off+24])
			d.add(nd, "Адрес, о котором речь", "icmpv6.nd.target_address", off+8, 16, ipVal(t), "")
			if typ == 135 {
				info += ": кто имеет " + t.String() + "?"
			} else {
				info += ": " + t.String()
			}
		}
	case 1, 3:
		d.r.flags["icmperr"] = true
		d.embeddedIP(nd, off+8, end)
	}
	d.infof("%s", info)
}

func (d *dis) igmp(off, end int) {
	nd := d.proto("igmp", "IGMP (группы рассылки)", off, end-off)
	if end-off < 8 {
		d.bad(nd, "короче заголовка IGMP (8 байт)", off, end-off)
		return
	}
	typ := d.b[off]
	name := map[uint8]string{0x11: "Запрос групп", 0x16: "Отчёт о группе v2", 0x17: "Выход из группы", 0x22: "Отчёт о группах v3"}[typ]
	if name == "" {
		name = "Тип " + hex8(typ)
	}
	d.add(nd, "Тип", "igmp.type", off, 1, numVal(uint64(typ)), name)
	g, _ := netip.AddrFromSlice(d.b[off+4 : off+8])
	if typ != 0x22 {
		d.add(nd, "Группа", "igmp.maddr", off+4, 4, ipVal(g), "")
		name += " " + g.String()
	}
	d.infof("%s", name)
}

// data показывает байты, которые не разобрали.
func (d *dis) data(off, end int) {
	if end <= off {
		return
	}
	nd := d.proto("data", "Данные", off, end-off)
	d.add(nd, "Длина", "data.len", off, end-off, numVal(uint64(end-off)), itoa(end-off)+" байт")
	if d.want != nil && (d.all || d.want["data.data"]) {
		d.set("data.data", strVal(string(d.b[off:end])))
	}
}
