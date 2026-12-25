package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ---------- TCP ----------

var tcpFlagNames = []struct {
	bit         uint8
	name, field string
	hint        string
}{
	{0x80, "CWR", "tcp.flags.cwr", "отправитель снизил скорость"},
	{0x40, "ECE", "tcp.flags.ece", "сигнал о перегрузке сети"},
	{0x20, "URG", "tcp.flags.urg", "срочные данные"},
	{0x10, "ACK", "tcp.flags.ack", "подтверждение получения"},
	{0x08, "PSH", "tcp.flags.push", "данные нужно сразу отдать программе"},
	{0x04, "RST", "tcp.flags.reset", "резкий разрыв соединения"},
	{0x02, "SYN", "tcp.flags.syn", "просьба открыть соединение"},
	{0x01, "FIN", "tcp.flags.fin", "просьба закрыть соединение"},
}

// infoFlagOrder: в описании флаги идут как у Wireshark: [SYN, ACK].
var infoFlagOrder = []uint8{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}

func (d *dis) tcp(off, end int) {
	nd := d.proto("tcp", "TCP (транспортный уровень)", off, end-off)
	if end-off < 20 {
		d.bad(nd, "короче заголовка TCP (20 байт)", off, end-off)
		return
	}
	b := d.b
	sp, dp := d.u16(off), d.u16(off+2)
	d.add(nd, "Порт отправителя", "tcp.srcport", off, 2, numVal(uint64(sp)), portName(sp, true))
	d.add(nd, "Порт получателя", "tcp.dstport", off+2, 2, numVal(uint64(dp)), portName(dp, true))
	d.set("tcp.port", numVal(uint64(sp)))
	d.set("tcp.port", numVal(uint64(dp)))
	if d.depth == 1 {
		d.r.Net.L4, d.r.Net.SPort, d.r.Net.DPort = 6, sp, dp
	}
	if nd != nil {
		nd.Value = fmt.Sprintf("порт %d → %d", sp, dp)
	}
	if d.ctx.Stream >= 0 && d.depth == 1 {
		d.add(nd, "Номер потока", "tcp.stream", off, 0, numVal(uint64(d.ctx.Stream)), "")
	}
	seq, ack := d.u32(off+4), d.u32(off+8)
	hl := int(b[off+12]>>4) * 4
	flags := b[off+13]
	d.add(nd, "Номер последовательности", "tcp.seq", off+4, 4, numVal(uint64(seq)), utoa(uint64(seq))+" (номер первого байта данных в потоке)")
	d.add(nd, "Номер подтверждения", "tcp.ack", off+8, 4, numVal(uint64(ack)), utoa(uint64(ack))+" (до какого байта всё получено)")
	d.add(nd, "Длина заголовка", "tcp.hdr_len", off+12, 1, numVal(uint64(hl)), itoa(hl)+" байт")
	var names []string
	fl := d.add(nd, "Флаги", "tcp.flags", off+13, 1, numVal(uint64(flags)), hex8(flags))
	for _, f := range tcpFlagNames {
		on := flags&f.bit != 0
		show := yesNo(on)
		if on {
			show += " (" + f.hint + ")"
		}
		d.add(fl, f.name, f.field, off+13, 1, boolVal(on), show)
	}
	for _, bit := range infoFlagOrder {
		for _, f := range tcpFlagNames {
			if f.bit == bit && flags&bit != 0 {
				names = append(names, f.name)
			}
		}
	}
	if fl != nil && len(names) > 0 {
		fl.Value += " (" + strings.Join(names, ", ") + ")"
	}
	win := d.u16(off + 14)
	d.add(nd, "Окно", "tcp.window_size_value", off+14, 2, numVal(uint64(win)), utoa(uint64(win))+" (сколько байт получатель готов принять)")
	d.add(nd, "Контрольная сумма", "tcp.checksum", off+16, 2, numVal(uint64(d.u16(off+16))), hex16(d.u16(off+16))+" (не проверяется)")
	d.add(nd, "Указатель срочности", "tcp.urgent_pointer", off+18, 2, numVal(uint64(d.u16(off+18))), "")
	syn, fin, rst := flags&0x02 != 0, flags&0x01 != 0, flags&0x04 != 0
	if d.depth == 1 {
		d.r.flags["syn"], d.r.flags["fin"], d.r.flags["rst"] = syn, fin, rst
	}
	if hl < 20 || hl > end-off {
		d.bad(nd, "неверная длина заголовка TCP", off+12, 1)
		d.infof("%d → %d [%s]", sp, dp, strings.Join(names, ", "))
		return
	}
	if hl > 20 {
		d.tcpOptions(nd, off+20, off+hl)
	}
	pay := off + hl
	plen := end - pay
	d.add(nd, "Данных", "tcp.len", pay, plen, numVal(uint64(plen)), itoa(plen)+" байт")
	if d.depth == 1 {
		d.r.TCP = TCPInfo{OK: true, Seq: seq, SYN: syn, ACK: flags&0x10 != 0, FIN: fin, RST: rst, PayOff: pay, PayLen: plen}
	}
	info := fmt.Sprintf("%d → %d [%s] Seq=%d", sp, dp, strings.Join(names, ", "), seq)
	if flags&0x10 != 0 {
		info += fmt.Sprintf(" Ack=%d", ack)
	}
	info += fmt.Sprintf(" Win=%d Len=%d", win, plen)
	d.setInfo(info)
	if plen <= 0 {
		return
	}
	if d.want != nil && (d.all || d.want["tcp.payload"]) {
		d.set("tcp.payload", strVal(string(b[pay:end])))
	}
	p := b[pay:end]
	switch {
	case sp == 53 || dp == 53:
		d.dns(pay, end, "dns", true)
	case looksHTTP(p):
		d.httpLike("http", pay, end)
	case looksTLS(p):
		d.tls(pay, end)
	default:
		d.data(pay, end)
	}
}

func (d *dis) tcpOptions(p *Node, off, end int) {
	nd := d.note(p, "Опции", itoa(end-off)+" байт", off, end-off)
	var list []string
	for i := off; i < end; {
		kind := d.b[i]
		if kind == 0 { // конец списка
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= end {
			d.bad(nd, "обрезанная опция TCP", i, end-i)
			break
		}
		l := int(d.b[i+1])
		if l < 2 || i+l > end {
			d.bad(nd, "неверная длина опции TCP", i, end-i)
			break // без этого опция длиной 0 зациклила бы разбор
		}
		o := d.b[i+2 : i+l]
		var s string
		switch {
		case kind == 2 && len(o) == 2:
			v := binary.BigEndian.Uint16(o)
			s = "MSS " + utoa(uint64(v))
			d.add(nd, "MSS (наибольший сегмент)", "tcp.options.mss_val", i, l, numVal(uint64(v)), utoa(uint64(v))+" байт")
		case kind == 3 && len(o) == 1:
			s = "масштаб окна ×" + utoa(1<<min(o[0], 14))
			d.add(nd, "Масштаб окна", "tcp.options.wscale.shift", i, l, numVal(uint64(o[0])), "×"+utoa(1<<min(o[0], 14)))
		case kind == 4:
			s = "SACK разрешён"
			d.note(nd, "SACK разрешён", "можно подтверждать куски вразнобой", i, l)
		case kind == 5:
			s = "SACK"
			d.note(nd, "SACK", itoa(len(o)/8)+" блок(ов)", i, l)
		case kind == 8 && len(o) == 8:
			s = "метки времени"
			tv, te := binary.BigEndian.Uint32(o), binary.BigEndian.Uint32(o[4:])
			d.add(nd, "Метка времени", "tcp.options.timestamp.tsval", i, l, numVal(uint64(tv)), fmt.Sprintf("TSval %d, TSecr %d", tv, te))
		default:
			s = "опция " + utoa(uint64(kind))
			d.note(nd, "Опция "+utoa(uint64(kind)), itoa(l)+" байт", i, l)
		}
		list = append(list, s)
		i += l
	}
	if nd != nil && len(list) > 0 {
		nd.Value = strings.Join(list, ", ")
	}
}

var wellKnown = map[uint16]string{
	20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp-сервер", 68: "dhcp-клиент", 80: "http",
	110: "pop3", 123: "ntp", 137: "netbios", 143: "imap", 161: "snmp", 443: "https", 445: "smb", 465: "smtps", 514: "syslog",
	587: "submission", 853: "dns-over-tls", 993: "imaps", 995: "pop3s", 1194: "openvpn", 1900: "ssdp", 3306: "mysql",
	3389: "rdp", 5222: "xmpp", 5353: "mdns", 5355: "llmnr", 5432: "postgresql", 5060: "sip", 6379: "redis", 8080: "http-alt",
	8443: "https-alt", 51820: "wireguard", 3478: "stun", 4500: "ipsec-nat", 500: "isakmp", 7000: "airplay", 62078: "iphone-sync",
}

func portName(p uint16, _ bool) string {
	if n, ok := wellKnown[p]; ok {
		return utoa(uint64(p)) + " (" + n + ")"
	}
	return utoa(uint64(p))
}

// ---------- UDP ----------

func (d *dis) udp(off, end int) {
	nd := d.proto("udp", "UDP (транспортный уровень)", off, end-off)
	if end-off < 8 {
		d.bad(nd, "короче заголовка UDP (8 байт)", off, end-off)
		return
	}
	sp, dp := d.u16(off), d.u16(off+2)
	ulen := int(d.u16(off + 4))
	d.add(nd, "Порт отправителя", "udp.srcport", off, 2, numVal(uint64(sp)), portName(sp, false))
	d.add(nd, "Порт получателя", "udp.dstport", off+2, 2, numVal(uint64(dp)), portName(dp, false))
	d.set("udp.port", numVal(uint64(sp)))
	d.set("udp.port", numVal(uint64(dp)))
	d.add(nd, "Длина", "udp.length", off+4, 2, numVal(uint64(ulen)), itoa(ulen)+" байт")
	d.add(nd, "Контрольная сумма", "udp.checksum", off+6, 2, numVal(uint64(d.u16(off+6))), hex16(d.u16(off+6))+" (не проверяется)")
	if nd != nil {
		nd.Value = fmt.Sprintf("порт %d → %d", sp, dp)
	}
	if d.depth == 1 {
		d.r.Net.L4, d.r.Net.SPort, d.r.Net.DPort = 17, sp, dp
		if d.ctx.Stream >= 0 {
			d.add(nd, "Номер потока", "udp.stream", off, 0, numVal(uint64(d.ctx.Stream)), "")
		}
	}
	switch {
	case ulen >= 8 && off+ulen <= end:
		end = off + ulen
	case ulen < 8 && ulen != 0:
		d.bad(nd, "длина UDP меньше заголовка", off+4, 2)
		return
	}
	d.end(nd, off, end)
	pay := off + 8
	plen := end - pay
	if d.depth == 1 {
		d.r.UDPPay = [2]int{pay, plen}
	}
	d.infof("%d → %d Len=%d", sp, dp, plen)
	if plen <= 0 {
		return
	}
	if d.want != nil && (d.all || d.want["udp.payload"]) {
		d.set("udp.payload", strVal(string(d.b[pay:end])))
	}
	p := d.b[pay:end]
	has := func(port uint16) bool { return sp == port || dp == port }
	switch {
	case has(53):
		d.dns(pay, end, "dns", false)
	case has(5353):
		d.dns(pay, end, "mdns", false)
	case has(5355):
		d.dns(pay, end, "llmnr", false)
	case has(67) || has(68):
		d.dhcp(pay, end)
	case has(123) && plen >= 48:
		d.ntp(pay, end)
	case has(1900) && looksHTTP(p):
		d.httpLike("ssdp", pay, end)
	case (has(443) || has(8443) || has(4433)) && d.quic(pay, end):
	default:
		d.data(pay, end)
	}
}

// ---------- DNS ----------

var dnsTypes = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR",
	41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA",
}

func dnsType(t uint16) string {
	if n, ok := dnsTypes[t]; ok {
		return n
	}
	return "TYPE" + utoa(uint64(t))
}

var dnsRcodes = map[uint16]string{0: "нет ошибки", 1: "ошибка формата", 2: "сбой сервера", 3: "нет такого имени", 4: "не поддерживается", 5: "отказано"}

const (
	maxDNSQuestions = 32
	maxDNSRecords   = 128
	maxDNSPointers  = 32 // переходов по сжатым ссылкам в одном имени
)

// dnsName читает имя со сжатием. base — начало сообщения DNS, ссылки
// отсчитываются от него. Ссылки могут указывать друг на друга по кругу,
// поэтому их число ограничено.
func (d *dis) dnsName(base, end, p int) (name string, next int, ok bool) {
	var sb strings.Builder
	next, hops, total := -1, 0, 0
	for {
		if p < base || p >= end {
			return "", 0, false
		}
		l := int(d.b[p])
		switch {
		case l == 0:
			if next < 0 {
				next = p + 1
			}
			if sb.Len() == 0 {
				return "<корень>", next, true
			}
			return sb.String(), next, true
		case l&0xc0 == 0xc0:
			if p+1 >= end {
				return "", 0, false
			}
			if next < 0 {
				next = p + 2
			}
			if hops++; hops > maxDNSPointers {
				return "", 0, false
			}
			p = base + ((l&0x3f)<<8 | int(d.b[p+1]))
		case l&0xc0 != 0:
			return "", 0, false // устаревшие типы меток
		default:
			if p+1+l > end {
				return "", 0, false
			}
			if total += l + 1; total > 255 {
				return "", 0, false
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.WriteString(printable(d.b[p+1:p+1+l], 63))
			p += 1 + l
		}
	}
}

func (d *dis) dns(off, end int, field string, overTCP bool) {
	label := map[string]string{"dns": "DNS (адреса по именам)", "mdns": "mDNS (имена в локальной сети)", "llmnr": "LLMNR (имена в локальной сети)"}[field]
	nd := d.proto(field, label, off, end-off)
	if overTCP {
		if end-off < 2 {
			d.bad(nd, "нет длины сообщения", off, end-off)
			return
		}
		ml := int(d.u16(off))
		d.add(nd, "Длина сообщения", "dns.length", off, 2, numVal(uint64(ml)), "")
		off += 2
		if off+ml < end {
			end = off + ml
		}
	}
	if end-off < 12 {
		d.bad(nd, "короче заголовка DNS (12 байт)", off, end-off)
		return
	}
	base := off
	id, fl := d.u16(off), d.u16(off+2)
	qr, op, rc := fl>>15 == 1, (fl>>11)&0xf, fl&0xf
	qd, an, ns, ar := int(d.u16(off+4)), int(d.u16(off+6)), int(d.u16(off+8)), int(d.u16(off+10))
	d.add(nd, "ID", "dns.id", off, 2, numVal(uint64(id)), hex16(id))
	kind := "запрос"
	if qr {
		kind = "ответ"
	}
	fn := d.add(nd, "Флаги", "dns.flags", off+2, 2, numVal(uint64(fl)), hex16(fl)+" ("+kind+")")
	d.add(fn, "Ответ", "dns.flags.response", off+2, 1, boolVal(qr), yesNo(qr))
	d.add(fn, "Операция", "dns.flags.opcode", off+2, 1, numVal(uint64(op)), "")
	if qr {
		rcs := dnsRcodes[rc]
		if rcs == "" {
			rcs = utoa(uint64(rc))
		}
		d.add(fn, "Код ответа", "dns.flags.rcode", off+3, 1, numVal(uint64(rc)), rcs)
	}
	d.add(nd, "Вопросов", "dns.count.queries", off+4, 2, numVal(uint64(qd)), "")
	d.add(nd, "Ответов", "dns.count.answers", off+6, 2, numVal(uint64(an)), "")
	d.add(nd, "Записей о серверах", "dns.count.auth_rr", off+8, 2, numVal(uint64(ns)), "")
	d.add(nd, "Дополнительных записей", "dns.count.add_rr", off+10, 2, numVal(uint64(ar)), "")

	info := "Запрос " + hex16(id)
	if qr {
		info = "Ответ " + hex16(id)
		if rc != 0 {
			info += " (" + dnsRcodes[rc] + ")"
		}
	}
	p := off + 12
	var qinfo []string
	if qd > 0 {
		qn := d.note(nd, "Вопросы", "", p, 0)
		start := p
		for i := 0; i < qd; i++ {
			if i >= maxDNSQuestions {
				d.bad(qn, "слишком много вопросов", p, 0)
				return
			}
			name, next, ok := d.dnsName(base, end, p)
			if !ok || next+4 > end {
				d.bad(qn, "не удалось прочитать вопрос", p, end-p)
				d.setInfo(info)
				return
			}
			t := d.u16(next)
			d.add(qn, "Имя", "dns.qry.name", p, next-p, strVal(name), "")
			d.add(qn, "Тип", "dns.qry.type", next, 2, numVal(uint64(t)), dnsType(t))
			qinfo = append(qinfo, dnsType(t)+" "+name)
			p = next + 4
		}
		d.end(qn, start, p)
	}
	info += " " + strings.Join(qinfo, ", ")
	var ainfo []string
	sections := []struct {
		n     int
		label string
	}{{an, "Ответы"}, {ns, "Серверы имён"}, {ar, "Дополнительно"}}
	count := 0
	for si, s := range sections {
		if s.n == 0 {
			continue
		}
		sn := d.note(nd, s.label, "", p, 0)
		start := p
		for i := 0; i < s.n; i++ {
			if count++; count > maxDNSRecords {
				d.bad(sn, "слишком много записей", p, 0)
				d.setInfo(info)
				return
			}
			np, txt, ok := d.dnsRR(sn, base, end, p)
			if !ok {
				d.setInfo(info)
				return
			}
			if si == 0 && txt != "" {
				ainfo = append(ainfo, txt)
			}
			p = np
		}
		d.end(sn, start, p)
	}
	if len(ainfo) > 0 {
		if len(ainfo) > 6 {
			ainfo = append(ainfo[:6], "…")
		}
		info += " → " + strings.Join(ainfo, ", ")
	}
	if nd != nil {
		nd.Value = info
	}
	d.setInfo(info)
}

// dnsRR разбирает одну запись. Возвращает, где начинается следующая.
func (d *dis) dnsRR(p *Node, base, end, at int) (int, string, bool) {
	name, q, ok := d.dnsName(base, end, at)
	if !ok || q+10 > end {
		d.bad(p, "не удалось прочитать запись", at, end-at)
		return 0, "", false
	}
	typ, class, ttl, rdlen := d.u16(q), d.u16(q+2), d.u32(q+4), int(d.u16(q+8))
	rd := q + 10
	if rd+rdlen > end {
		d.bad(p, "данные записи не помещаются в пакет", at, end-at)
		return 0, "", false
	}
	if typ == 41 { // OPT: служебная запись EDNS
		d.note(p, "EDNS", fmt.Sprintf("размер UDP-буфера %d", class), at, rd+rdlen-at)
		return rd + rdlen, "", true
	}
	var short string
	var v val
	field := ""
	switch {
	case typ == 1 && rdlen == 4, typ == 28 && rdlen == 16:
		a, _ := netip.AddrFromSlice(d.b[rd : rd+rdlen])
		v, short = ipVal(a), a.String()
		field = map[uint16]string{1: "dns.a", 28: "dns.aaaa"}[typ]
	case typ == 5 || typ == 2 || typ == 12:
		if n, _, ok := d.dnsName(base, end, rd); ok {
			v, short = strVal(n), n
			field = map[uint16]string{5: "dns.cname", 2: "dns.ns", 12: "dns.ptr.domain_name"}[typ]
		}
	case typ == 15 && rdlen >= 3:
		if n, _, ok := d.dnsName(base, end, rd+2); ok {
			v, short, field = strVal(n), fmt.Sprintf("%d %s", d.u16(rd), n), "dns.mx.mail_exchange"
		}
	case typ == 33 && rdlen >= 7:
		if n, _, ok := d.dnsName(base, end, rd+6); ok {
			short = fmt.Sprintf("%s:%d", n, d.u16(rd+4))
			v, field = strVal(n), "dns.srv.target"
			d.set("dns.srv.port", numVal(uint64(d.u16(rd+4))))
		}
	case typ == 16:
		var parts []string
		for i := rd; i < rd+rdlen && len(parts) < 16; {
			l := int(d.b[i])
			if i+1+l > rd+rdlen {
				break
			}
			parts = append(parts, printable(d.b[i+1:i+1+l], 255))
			i += 1 + l
		}
		short = strings.Join(parts, " ")
		v, field = strVal(short), "dns.txt"
	case (typ == 64 || typ == 65) && rdlen >= 3:
		if n, _, ok := d.dnsName(base, end, rd+2); ok {
			short = fmt.Sprintf("приоритет %d, %s", d.u16(rd), n)
		}
	case typ == 6:
		if n, _, ok := d.dnsName(base, end, rd); ok {
			short = n
		}
	}
	if short == "" {
		short = itoa(rdlen) + " байт"
	}
	show := fmt.Sprintf("%s %s %s (TTL %d с)", name, dnsType(typ), printable([]byte(short), maxTextLen), ttl)
	rn := d.note(p, "Запись", show, at, rd+rdlen-at)
	d.add(rn, "Имя", "dns.resp.name", at, q-at, strVal(name), "")
	d.add(rn, "Тип", "dns.resp.type", q, 2, numVal(uint64(typ)), dnsType(typ))
	d.add(rn, "TTL", "dns.resp.ttl", q+4, 4, numVal(uint64(ttl)), utoa(uint64(ttl))+" с")
	if field != "" {
		d.add(rn, "Значение", field, rd, rdlen, v, "")
	}
	return rd + rdlen, dnsType(typ) + " " + short, true
}

// ---------- HTTP и SSDP ----------

var httpStarts = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "HTTP/1.", "NOTIFY ", "M-SEARCH "}

func looksHTTP(b []byte) bool {
	for _, m := range httpStarts {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}

var httpHeaderFields = map[string]string{
	"host": "http.host", "user-agent": "http.user_agent", "content-type": "http.content_type", "content-length": "http.content_length",
	"server": "http.server", "location": "http.location", "referer": "http.referer", "cookie": "http.cookie", "set-cookie": "http.set_cookie",
	"accept": "http.accept", "connection": "http.connection", "authorization": "http.authorization", "upgrade": "http.upgrade",
	"st": "ssdp.st", "nt": "ssdp.nt", "usn": "ssdp.usn",
}

const maxHTTPLines = 100

func (d *dis) httpLike(field string, off, end int) {
	label := map[string]string{"http": "HTTP (веб без шифрования)", "ssdp": "SSDP (поиск устройств в сети)"}[field]
	nd := d.proto(field, label, off, end-off)
	b := d.b[off:end]
	hdrEnd := bytes.Index(b, []byte("\r\n\r\n"))
	head := b
	if hdrEnd >= 0 {
		head = b[:hdrEnd]
	}
	pos := off
	for i := 0; len(head) > 0; i++ {
		line, rest, _ := bytes.Cut(head, []byte("\r\n"))
		lineOff := pos
		pos += len(line) + 2
		head = rest
		if i >= maxHTTPLines {
			d.note(nd, "Ещё строки", "не показаны", lineOff, end-lineOff)
			break
		}
		if i == 0 {
			d.httpFirst(nd, field, line, lineOff)
			continue
		}
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			d.note(nd, "Строка", printable(line, maxTextLen), lineOff, len(line))
			continue
		}
		hn := printable(bytes.TrimSpace(name), 64)
		hv := printable(bytes.TrimSpace(value), maxTextLen)
		f := httpHeaderFields[strings.ToLower(hn)]
		v := strVal(hv)
		if f == "http.content_length" {
			if n, err := strconv.ParseUint(hv, 10, 63); err == nil {
				v = numVal(n)
			}
		}
		d.add(nd, hn, f, lineOff, len(line), v, hv)
	}
	if hdrEnd >= 0 && hdrEnd+4 < len(b) {
		n := len(b) - hdrEnd - 4
		d.add(nd, "Тело", "http.file_data", off+hdrEnd+4, n, strVal(printable(b[hdrEnd+4:], 64)), itoa(n)+" байт")
	} else if hdrEnd < 0 {
		d.note(nd, "Заголовки продолжаются", "в следующих пакетах", off, 0)
	}
}

func (d *dis) httpFirst(nd *Node, field string, line []byte, off int) {
	s := printable(line, maxTextLen)
	d.setInfo(s)
	if nd != nil {
		nd.Value = s
	}
	parts := strings.SplitN(s, " ", 3)
	if strings.HasPrefix(s, "HTTP/") {
		d.set("http.response", val{})
		d.add(nd, "Версия", "http.response.version", off, len(parts[0]), strVal(parts[0]), "")
		if len(parts) > 1 {
			v := strVal(parts[1])
			if n, err := strconv.ParseUint(parts[1], 10, 16); err == nil {
				v = numVal(n)
			}
			d.add(nd, "Код ответа", "http.response.code", off, len(line), v, parts[1])
		}
		if len(parts) > 2 {
			d.add(nd, "Пояснение", "http.response.phrase", off, len(line), strVal(parts[2]), "")
		}
		return
	}
	d.set("http.request", val{})
	d.add(nd, "Метод", "http.request.method", off, len(parts[0]), strVal(parts[0]), "")
	if len(parts) > 1 {
		d.add(nd, "Адрес (URI)", "http.request.uri", off, len(line), strVal(parts[1]), "")
	}
	if len(parts) > 2 {
		d.add(nd, "Версия", "http.request.version", off, len(line), strVal(parts[2]), "")
	}
}

// ---------- TLS ----------

func looksTLS(b []byte) bool {
	return len(b) >= 5 && b[0] >= 20 && b[0] <= 24 && b[1] == 3 && b[2] <= 4 && int(binary.BigEndian.Uint16(b[3:])) <= 18432
}

var tlsRecordTypes = map[uint8]string{20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data", 24: "Heartbeat"}

var tlsVersions = map[uint16]string{0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}

func tlsVersion(v uint16) string {
	if n, ok := tlsVersions[v]; ok {
		return n + " (" + hex16(v) + ")"
	}
	if v&0x0f0f == 0x0a0a {
		return "GREASE (" + hex16(v) + ")"
	}
	return hex16(v)
}

var tlsHandshakeTypes = map[uint8]string{
	0: "Hello Request", 1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 8: "Encrypted Extensions", 11: "Certificate",
	12: "Server Key Exchange", 13: "Certificate Request", 14: "Server Hello Done", 15: "Certificate Verify", 16: "Client Key Exchange", 20: "Finished",
}

var tlsExtensions = map[uint16]string{
	0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats", 13: "signature_algorithms",
	16: "application_layer_protocol_negotiation", 18: "signed_certificate_timestamp", 21: "padding", 23: "extended_master_secret",
	27: "compress_certificate", 28: "record_size_limit", 35: "session_ticket", 41: "pre_shared_key", 43: "supported_versions",
	45: "psk_key_exchange_modes", 51: "key_share", 17513: "application_settings", 65037: "encrypted_client_hello", 65281: "renegotiation_info",
}

var tlsSuites = map[uint16]string{
	0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
}

const maxTLSMessages = 16

func (d *dis) tls(off, end int) {
	nd := d.proto("tls", "TLS (шифрование)", off, end-off)
	var infos []string
	p := off
	for i := 0; p+5 <= end; i++ {
		if i >= maxTLSRecords {
			d.note(nd, "Ещё записи", "не показаны", p, end-p)
			break
		}
		typ, ver, l := d.b[p], d.u16(p+1), int(d.u16(p+3))
		if typ < 20 || typ > 24 || d.b[p+1] != 3 {
			d.note(nd, "Продолжение данных", itoa(end-p)+" байт", p, end-p)
			break
		}
		name := tlsRecordTypes[typ]
		recEnd := p + 5 + l
		partial := recEnd > end
		if partial {
			recEnd = end
		}
		rn := d.note(nd, "Запись TLS", name+", "+itoa(l)+" байт", p, recEnd-p)
		d.add(rn, "Тип содержимого", "tls.record.content_type", p, 1, numVal(uint64(typ)), name+" ("+utoa(uint64(typ))+")")
		d.add(rn, "Версия", "tls.record.version", p+1, 2, numVal(uint64(ver)), tlsVersion(ver))
		d.add(rn, "Длина", "tls.record.length", p+3, 2, numVal(uint64(l)), itoa(l)+" байт")
		if partial {
			d.note(rn, "Запись не целиком", "продолжение в следующих пакетах", p, recEnd-p)
		}
		switch typ {
		case 22:
			infos = append(infos, d.tlsHandshake(rn, p+5, recEnd)...)
		case 23:
			d.note(rn, "Зашифрованные данные", "прочитать нельзя: ключи есть только у программы и сервера", p+5, recEnd-p-5)
			infos = append(infos, "Application Data")
		case 21:
			if l == 2 && !partial {
				lvl, desc := d.b[p+5], d.b[p+6]
				d.add(rn, "Уровень", "tls.alert_message.level", p+5, 1, numVal(uint64(lvl)), map[uint8]string{1: "предупреждение", 2: "фатальная ошибка"}[lvl])
				d.add(rn, "Причина", "tls.alert_message.desc", p+6, 1, numVal(uint64(desc)), utoa(uint64(desc)))
				infos = append(infos, "Alert")
			} else {
				infos = append(infos, "Encrypted Alert")
			}
		default:
			infos = append(infos, name)
		}
		if partial {
			break
		}
		p = recEnd
	}
	// повторы подряд схлопываем: «Application Data, Application Data» → одно
	var uniq []string
	for _, s := range infos {
		if len(uniq) == 0 || uniq[len(uniq)-1] != s {
			uniq = append(uniq, s)
		}
	}
	if len(uniq) > 0 {
		d.setInfo(strings.Join(uniq, ", "))
		if nd != nil {
			nd.Value = strings.Join(uniq, ", ")
		}
	}
}

func (d *dis) tlsHandshake(p *Node, off, end int) []string {
	var infos []string
	for i, q := 0, off; q+4 <= end && i < maxTLSMessages; i++ {
		typ := d.b[q]
		l := int(d.b[q+1])<<16 | int(d.u16(q+2))
		name, known := tlsHandshakeTypes[typ]
		if !known || q+4+l > end && i > 0 || l > 1<<16 && typ != 11 {
			// После Change Cipher Spec рукопожатие зашифровано: тип и длина — шум.
			d.note(p, "Зашифрованное сообщение рукопожатия", itoa(end-q)+" байт", q, end-q)
			infos = append(infos, "Encrypted Handshake Message")
			break
		}
		mEnd := min(q+4+l, end)
		hn := d.note(p, "Рукопожатие", name, q, mEnd-q)
		d.add(hn, "Тип", "tls.handshake.type", q, 1, numVal(uint64(typ)), name+" ("+utoa(uint64(typ))+")")
		d.add(hn, "Длина", "tls.handshake.length", q+1, 3, numVal(uint64(l)), itoa(l)+" байт")
		info := name
		switch typ {
		case 1, 2:
			if sni := d.tlsHello(hn, typ == 1, q+4, mEnd); sni != "" {
				info += " (SNI=" + sni + ")"
			}
		}
		infos = append(infos, info)
		q = mEnd
	}
	return infos
}

// tlsHello разбирает Client Hello и Server Hello. Возвращает SNI.
func (d *dis) tlsHello(p *Node, client bool, off, end int) (sni string) {
	q := off
	need := func(n int) bool {
		if q+n > end {
			d.bad(p, "приветствие TLS обрезано", q, end-q)
			return false
		}
		return true
	}
	if !need(34) {
		return
	}
	ver := d.u16(q)
	d.add(p, "Версия", "tls.handshake.version", q, 2, numVal(uint64(ver)), tlsVersion(ver))
	d.note(p, "Случайное число", hex.EncodeToString(d.b[q+2:q+34]), q+2, 32)
	q += 34
	if !need(1) {
		return
	}
	sl := int(d.b[q])
	if !need(1 + sl) {
		return
	}
	d.note(p, "ID сессии", itoa(sl)+" байт", q, 1+sl)
	q += 1 + sl
	if client {
		if !need(2) {
			return
		}
		cl := int(d.u16(q))
		if !need(2 + cl) {
			return
		}
		d.note(p, "Шифры, которые предлагает клиент", itoa(cl/2)+" шт.", q, 2+cl)
		q += 2 + cl
		if !need(1) {
			return
		}
		ml := int(d.b[q])
		if !need(1 + ml) {
			return
		}
		q += 1 + ml
	} else {
		if !need(3) {
			return
		}
		cs := d.u16(q)
		csn := tlsSuites[cs]
		if csn == "" {
			csn = hex16(cs)
		}
		d.add(p, "Выбранный шифр", "tls.handshake.ciphersuite", q, 2, numVal(uint64(cs)), csn)
		q += 3
	}
	if q+2 > end {
		return // расширений нет
	}
	el := int(d.u16(q))
	q += 2
	eEnd := q + el
	if eEnd > end {
		d.bad(p, "расширения не помещаются в сообщение", q, end-q)
		eEnd = end
	}
	en := d.note(p, "Расширения", itoa(el)+" байт", q-2, eEnd-q+2)
	for n := 0; q+4 <= eEnd; n++ {
		typ, l := d.u16(q), int(d.u16(q+2))
		if q+4+l > eEnd {
			d.bad(en, "расширение длиннее списка", q, eEnd-q)
			break
		}
		x := d.b[q+4 : q+4+l]
		name := tlsExtensions[typ]
		if name == "" {
			name = utoa(uint64(typ))
			if typ&0x0f0f == 0x0a0a {
				name = "GREASE"
			}
		}
		xn := d.add(en, "Расширение", "tls.handshake.extension.type", q, 4+l, numVal(uint64(typ)), name)
		switch typ {
		case 0:
			// список: длина(2), тип(1), длина имени(2), имя
			if len(x) >= 5 && x[2] == 0 {
				nl := int(binary.BigEndian.Uint16(x[3:]))
				if 5+nl <= len(x) {
					sni = printable(x[5:5+nl], 255)
					d.add(xn, "Имя сервера (SNI)", "tls.handshake.extensions_server_name", q+9, nl, strVal(sni), sni+" (к какому сайту подключается программа)")
				}
			}
		case 16:
			if len(x) >= 2 {
				var list []string
				for i := 2; i < len(x) && len(list) < 16; {
					pl := int(x[i])
					if i+1+pl > len(x) {
						break
					}
					s := printable(x[i+1:i+1+pl], 64)
					list = append(list, s)
					d.set("tls.handshake.extensions_alpn_str", strVal(s))
					i += 1 + pl
				}
				if xn != nil {
					xn.Value += ": " + strings.Join(list, ", ")
				}
			}
		case 43:
			var list []string
			if client && len(x) >= 1 {
				for i := 1; i+1 < len(x) && i <= int(x[0]) && len(list) < 16; i += 2 {
					v := binary.BigEndian.Uint16(x[i:])
					list = append(list, tlsVersion(v))
					d.set("tls.handshake.extensions.supported_version", numVal(uint64(v)))
				}
			} else if len(x) == 2 {
				v := binary.BigEndian.Uint16(x)
				list = append(list, tlsVersion(v))
				d.set("tls.handshake.extensions.supported_version", numVal(uint64(v)))
				if v == 0x0304 {
					d.note(p, "Итоговая версия", "TLS 1.3", q, 4+l)
				}
			}
			if xn != nil {
				xn.Value += ": " + strings.Join(list, ", ")
			}
		}
		q += 4 + l
	}
	return sni
}

// ---------- DHCP ----------

var dhcpTypes = map[uint8]string{1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}

func (d *dis) dhcp(off, end int) {
	nd := d.proto("dhcp", "DHCP (выдача адресов в сети)", off, end-off)
	if end-off < 240 {
		d.bad(nd, "короче заголовка DHCP (240 байт)", off, end-off)
		return
	}
	b := d.b
	op := b[off]
	d.add(nd, "Направление", "dhcp.type", off, 1, numVal(uint64(op)), map[uint8]string{1: "запрос клиента", 2: "ответ сервера"}[op])
	xid := d.u32(off + 4)
	d.add(nd, "ID транзакции", "dhcp.id", off+4, 4, numVal(uint64(xid)), hex32(xid))
	ip4 := func(label, field string, at int) {
		a, _ := netip.AddrFromSlice(b[at : at+4])
		d.add(nd, label, field, at, 4, ipVal(a), "")
	}
	ip4("Адрес клиента", "dhcp.ip.client", off+12)
	ip4("Выданный адрес", "dhcp.ip.your", off+16)
	ip4("Адрес сервера", "dhcp.ip.server", off+20)
	ip4("Адрес ретранслятора", "dhcp.ip.relay", off+24)
	hl := min(int(b[off+2]), 16)
	mac := macString(b[off+28 : off+28+hl])
	d.add(nd, "MAC клиента", "dhcp.hw.mac_addr", off+28, hl, strVal(mac), "")
	if d.u32(off+236) != 0x63825363 {
		d.note(nd, "BOOTP", "без опций DHCP", off+236, 4)
		d.setInfo("BOOTP, ID " + hex32(xid))
		return
	}
	on := d.note(nd, "Опции", "", off+240, end-off-240)
	msg, host := "", ""
	for i := off + 240; i < end; {
		code := b[i]
		if code == 0 {
			i++
			continue
		}
		if code == 255 {
			break
		}
		if i+1 >= end {
			d.bad(on, "обрезанная опция", i, end-i)
			break
		}
		l := int(b[i+1])
		if i+2+l > end {
			d.bad(on, "опция длиннее пакета", i, end-i)
			break
		}
		o := b[i+2 : i+2+l]
		switch {
		case code == 53 && l == 1:
			msg = dhcpTypes[o[0]]
			d.add(on, "Тип сообщения", "dhcp.option.dhcp", i, 2+l, numVal(uint64(o[0])), msg)
		case code == 12:
			host = printable(o, 64)
			d.add(on, "Имя устройства", "dhcp.option.hostname", i, 2+l, strVal(host), "")
		case code == 60:
			d.add(on, "Производитель (vendor class)", "dhcp.option.vendor_class_id", i, 2+l, strVal(printable(o, 128)), "")
		case (code == 50 || code == 54 || code == 1 || code == 3) && l == 4:
			a, _ := netip.AddrFromSlice(o)
			f := map[uint8]string{50: "dhcp.option.requested_ip_address", 54: "dhcp.option.dhcp_server_id", 1: "dhcp.option.subnet_mask", 3: "dhcp.option.router"}[code]
			lb := map[uint8]string{50: "Просит адрес", 54: "DHCP-сервер", 1: "Маска подсети", 3: "Маршрутизатор"}[code]
			d.add(on, lb, f, i, 2+l, ipVal(a), "")
		case code == 6 && l%4 == 0:
			var list []string
			for j := 0; j+4 <= l && j < 64; j += 4 {
				a, _ := netip.AddrFromSlice(o[j : j+4])
				list = append(list, a.String())
				d.set("dhcp.option.domain_name_server", ipVal(a))
			}
			d.note(on, "DNS-серверы", strings.Join(list, ", "), i, 2+l)
		case code == 51 && l == 4:
			s := binary.BigEndian.Uint32(o)
			d.add(on, "Срок аренды", "dhcp.option.ip_address_lease_time", i, 2+l, numVal(uint64(s)), (time.Duration(s) * time.Second).String())
		default:
			d.note(on, "Опция "+utoa(uint64(code)), itoa(l)+" байт", i, 2+l)
		}
		i += 2 + l
	}
	if msg == "" {
		msg = "BOOTP"
	}
	info := "DHCP " + msg + ", ID " + hex32(xid)
	if host != "" {
		info += ", " + host
	}
	d.setInfo(info)
}

// ---------- NTP ----------

func (d *dis) ntp(off, end int) {
	nd := d.proto("ntp", "NTP (точное время)", off, end-off)
	b0 := d.b[off]
	ver, mode := (b0>>3)&7, b0&7
	modes := map[uint8]string{1: "симметричный активный", 2: "симметричный пассивный", 3: "клиент", 4: "сервер", 5: "рассылка", 6: "управление"}
	d.add(nd, "Версия", "ntp.version", off, 1, numVal(uint64(ver)), "")
	d.add(nd, "Режим", "ntp.mode", off, 1, numVal(uint64(mode)), modes[mode])
	d.add(nd, "Уровень (stratum)", "ntp.stratum", off+1, 1, numVal(uint64(d.b[off+1])), "")
	if sec := d.u32(off + 40); sec != 0 {
		t := time.Unix(int64(sec)-2208988800, 0).UTC()
		d.note(nd, "Время отправки", t.Format("2006-01-02 15:04:05 UTC"), off+40, 8)
	}
	d.setInfo(fmt.Sprintf("NTP версия %d, %s", ver, modes[mode]))
}

// ---------- QUIC ----------

var quicLongTypes = []string{"Initial", "0-RTT", "Handshake", "Retry"}

// quic возвращает false, если это не похоже на QUIC.
func (d *dis) quic(off, end int) bool {
	b0 := d.b[off]
	if b0&0x40 == 0 && b0&0x80 == 0 {
		return false
	}
	if b0&0x80 == 0 {
		nd := d.proto("quic", "QUIC (HTTP/3)", off, end-off)
		d.add(nd, "Форма заголовка", "quic.header_form", off, 1, numVal(0), "короткая (данные)")
		d.note(nd, "Защищённые данные", itoa(end-off)+" байт", off, end-off)
		d.setInfo("QUIC: защищённые данные")
		return true
	}
	if end-off < 7 {
		return false
	}
	ver := d.u32(off + 1)
	dl := int(d.b[off+5])
	if dl > 20 || off+6+dl+1 > end {
		return false
	}
	nd := d.proto("quic", "QUIC (HTTP/3)", off, end-off)
	d.add(nd, "Форма заголовка", "quic.header_form", off, 1, numVal(1), "длинная (установка соединения)")
	d.add(nd, "Версия", "quic.version", off+1, 4, numVal(uint64(ver)), hex32(ver))
	kind := "Version Negotiation"
	if ver != 0 {
		kind = quicLongTypes[(b0>>4)&3]
		d.add(nd, "Тип пакета", "quic.long.packet_type", off, 1, numVal(uint64((b0>>4)&3)), kind)
	}
	dcid := hex.EncodeToString(d.b[off+6 : off+6+dl])
	d.add(nd, "ID соединения получателя", "quic.dcid", off+6, dl, strVal(dcid), "")
	sp := off + 6 + dl
	if sl := int(d.b[sp]); sl <= 20 && sp+1+sl <= end {
		d.add(nd, "ID соединения отправителя", "quic.scid", sp+1, sl, strVal(hex.EncodeToString(d.b[sp+1:sp+1+sl])), "")
	}
	d.setInfo("QUIC " + kind + ", DCID=" + dcid)
	return true
}
