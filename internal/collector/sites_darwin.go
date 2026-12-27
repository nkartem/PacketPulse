//go:build darwin

package collector

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/nkartem/PacketPulse/internal/wire"
)

// Настоящие имена сайтов. Обратный DNS отдаёт имя сервера у хостинга
// (server-18-66.r.cloudfront.net), а программа запрашивала другое. Его видно:
//   - в начале TLS-соединения (SNI): точно для этого соединения;
//   - в ответе DNS: какое имя превратилось в этот IP. На одном IP бывает
//     много сайтов, поэтому это запасной вариант (нужен для QUIC).
//
// Всё это читается из пакетов, поэтому работает только под sudo.

const (
	maxNames   = 4096
	maxHellos  = 256
	maxHello   = 16 << 10
	maxFlights = 2048
	flightIdle = 5 * time.Second
)

// recent это словарь ограниченного размера: когда он заполнился, самая
// старая половина записей забывается.
type recent[K comparable] struct{ cur, prev map[K]string }

func (r *recent[K]) set(k K, v string) {
	if r.cur == nil || len(r.cur) >= maxNames {
		r.prev, r.cur = r.cur, map[K]string{}
	}
	r.cur[k] = v
}

func (r *recent[K]) get(k K) string {
	if v, ok := r.cur[k]; ok {
		return v
	}
	return r.prev[k]
}

// hello собирает начало TLS-соединения, разбитое на несколько пакетов.
type hello struct {
	data []byte
	next uint32 // номер следующего байта TCP
}

// flight это TCP-соединение, начало которого видел захват.
type flight struct {
	iface       string
	first, last time.Time
	rx, tx      uint64
}

// observe узнаёт имя сайта и ведёт учёт соединений. k с точки зрения Mac,
// вызывать под c.mu.
func (c *capture) observe(iface string, k flowKey, out bool, pkt gopacket.Packet) {
	if k.proto == "udp" {
		if !out && k.rport == 53 {
			c.learnDNS(pkt)
		}
		if u, ok := pkt.TransportLayer().(*layers.UDP); ok {
			rtpSeen.see(k.lport, u.Payload, pkt.Metadata().Timestamp)
		}
		return
	}
	tcp, ok := pkt.TransportLayer().(*layers.TCP)
	if !ok {
		return
	}
	if tcp.SYN && !tcp.ACK { // новое соединение, возможно, на прежнем порту
		c.sites.set(k, "")
		delete(c.hellos, k)
		if len(c.flights) < maxFlights {
			c.flights[k] = &flight{iface: iface, first: pkt.Metadata().Timestamp}
		}
	}
	if f := c.flights[k]; f != nil {
		f.last = pkt.Metadata().Timestamp
		if n := uint64(pkt.Metadata().Length); out {
			f.tx += n
		} else {
			f.rx += n
		}
	}
	if len(tcp.Payload) > 0 && iface != "lo0" {
		signs, host, path := wire.RequestSigns(tcp.Payload)
		for _, s := range signs {
			c.attacks.add(httpAttack{out: out, remote: k.rmt.String(), host: host, path: path, sign: s})
		}
	}
	if out && len(tcp.Payload) > 0 && c.sites.get(k) == "" {
		c.learnTLS(k, tcp)
	}
}

func (c *capture) learnTLS(k flowKey, tcp *layers.TCP) {
	h := c.hellos[k]
	if h == nil {
		if tcp.Payload[0] != 0x16 {
			return
		}
		if len(c.hellos) >= maxHellos {
			clear(c.hellos) // недособранные остатки
		}
		h = &hello{next: tcp.Seq}
		c.hellos[k] = h
	}
	if tcp.Seq != h.next {
		return // повторная отправка
	}
	h.data = append(h.data, tcp.Payload...)
	h.next += uint32(len(tcp.Payload))
	b := h.data
	if len(b) >= 6 && b[1] == 3 && b[5] == 1 {
		if name := tlsSNI(b); name != "" {
			c.sites.set(k, name)
			delete(c.hellos, k)
			return
		}
	}
	notHello := len(b) >= 6 && (b[1] != 3 || b[5] != 1)
	complete := len(b) >= 5 && len(b) >= 5+int(b[3])<<8+int(b[4])
	if notHello || complete || len(b) > maxHello {
		delete(c.hellos, k)
	}
}

func (c *capture) learnDNS(pkt gopacket.Packet) {
	dns, ok := pkt.Layer(layers.LayerTypeDNS).(*layers.DNS)
	if !ok || !dns.QR || len(dns.Questions) == 0 {
		return
	}
	name := strings.TrimSuffix(string(dns.Questions[0].Name), ".")
	for _, rr := range dns.Answers {
		if rr.Type != layers.DNSTypeA && rr.Type != layers.DNSTypeAAAA {
			continue
		}
		if a, ok := netip.AddrFromSlice(rr.IP); ok {
			c.dnsNames.set(a.Unmap(), name)
		}
	}
}

// siteName возвращает имя сайта и откуда оно известно: "sni" или "dns".
func (c *capture) siteName(proto, laddr, lport, raddr, rport string) (string, string) {
	la, err1 := netip.ParseAddr(stripZone(laddr))
	ra, err2 := netip.ParseAddr(stripZone(raddr))
	if err2 != nil {
		return "", ""
	}
	lp, _ := strconv.Atoi(lport)
	rp, _ := strconv.Atoi(rport)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err1 != nil {
		la = netip.Addr{} // такого потока нет, остаётся имя из DNS
	}
	return c.siteOf(flowKey{strings.TrimRight(proto, "46"), la, ra, uint16(lp), uint16(rp)})
}

// siteOf то же для потока. Вызывать под c.mu.
func (c *capture) siteOf(k flowKey) (string, string) {
	if n := c.sites.get(k); n != "" {
		return n, "sni"
	}
	if n := c.dnsNames.get(k.rmt.Unmap()); n != "" {
		return n, "dns"
	}
	return "", ""
}

func siteName(proto, laddr, lport, raddr, rport string) (string, string) {
	return cap0.siteName(proto, laddr, lport, raddr, rport)
}

// takeFinished отдаёт соединения, в которых больше нет пакетов.
func (c *capture) takeFinished(now time.Time) []shortFlow {
	var res []shortFlow
	c.mu.Lock()
	for k, f := range c.flights {
		if now.Sub(f.last) < flightIdle {
			continue
		}
		delete(c.flights, k)
		ver := "4"
		if k.rmt.Is6() {
			ver = "6"
		}
		res = append(res, shortFlow{Proto: k.proto + ver, LocalAddr: k.local.String(), LocalPort: strconv.Itoa(int(k.lport)),
			RemoteAddr: k.rmt.String(), RemotePort: strconv.Itoa(int(k.rport)), Interface: f.iface, First: f.first, Last: f.last, Rx: f.rx, Tx: f.tx})
	}
	c.mu.Unlock()
	for i := range res {
		f := &res[i]
		f.Site, _ = c.siteName(f.Proto, f.LocalAddr, f.LocalPort, f.RemoteAddr, f.RemotePort)
	}
	return res
}

func takeHTTPAttacks() attackQueue {
	cap0.mu.Lock()
	defer cap0.mu.Unlock()
	res := cap0.attacks
	cap0.attacks = attackQueue{}
	return res
}

func takeFinishedFlows(now time.Time) []shortFlow { return cap0.takeFinished(now) }
