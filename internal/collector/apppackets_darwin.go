package collector

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Захват не знает, чей это пакет: это знает nettop. Поэтому каждый замер
// соединений подписывает потоки в памяти именем программы. Подпись остаётся и
// после того, как соединение закрылось.

// ownerPort: сокет без адресата (UDP): по нему видно только свой порт.
type ownerPort struct {
	proto string
	port  uint16
}

// noteOwners запоминает, каким программам принадлежат перехваченные потоки.
func (c *capture) noteOwners(now time.Time, conns []Connection) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.flows) == 0 {
		return
	}
	exact, ports := map[flowKey]string{}, map[ownerPort]string{}
	for i := range conns {
		n := &conns[i]
		if n.App == "" || n.Interface == "lo0" || n.Scope == "local" {
			continue // обмен внутри компьютера в историю тоже не входит
		}
		lp, err := strconv.ParseUint(n.LocalPort, 10, 16)
		if err != nil {
			continue
		}
		proto := strings.TrimRight(n.Proto, "46")
		if proto == "quic" {
			proto = "udp"
		}
		la, err1 := netip.ParseAddr(stripZone(n.LocalAddr))
		ra, err2 := netip.ParseAddr(stripZone(n.RemoteAddr))
		rp, err3 := strconv.ParseUint(n.RemotePort, 10, 16)
		if err1 == nil && err2 == nil && err3 == nil && !ra.IsUnspecified() {
			own(exact, flowKey{proto, la.Unmap(), ra.Unmap(), uint16(lp), uint16(rp)}, n.App)
		} else {
			own(ports, ownerPort{proto, uint16(lp)}, n.App)
		}
	}
	for k, f := range c.flows {
		app, ok := exact[k]
		if !ok {
			app = ports[ownerPort{k.proto, k.lport}]
		}
		if app == "" {
			continue
		}
		if f.app != "" && f.app != app {
			f.appFrom = f.appSeen // порт достался другой программе: прежние пакеты не её
		}
		f.app, f.appSeen = app, now
	}
}

// own записывает владельца. Если их несколько, чей пакет, сказать нельзя.
func own[K comparable](m map[K]string, k K, app string) {
	if prev, ok := m[k]; ok && prev != app {
		app = ""
	}
	m[k] = app
}

// appPackets отдаёт последние пакеты программы app по всем её соединениям.
func (c *capture) appPackets(app string) AppPacketsResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	res := AppPacketsResult{Supported: true, Enabled: c.enabled, Error: c.err, Since: c.since, Conns: []AppConn{}, Packets: []AppPacket{}}
	local := c.localAddrs()
	for k, f := range c.flows {
		if f.app == "" && !local[k.rmt] {
			res.Unknown += len(f.pkts)
		}
		if app == "" || f.app != app {
			continue
		}
		lp, rp := strconv.Itoa(int(k.lport)), strconv.Itoa(int(k.rport))
		site, _ := c.siteOf(k)
		conn := len(res.Conns)
		res.Conns = append(res.Conns, AppConn{Proto: k.proto, LocalPort: lp, RemoteAddr: k.rmt.String(), RemotePort: rp,
			Service: serviceName(k.proto, rp, lp), Scope: scopeOf(k.rmt.String()), Site: site, SeenIn: f.seenIn, SeenOut: f.seen})
		for _, p := range f.pkts {
			if p.Time.After(f.appFrom) {
				res.Packets = append(res.Packets, AppPacket{Time: p.Time, Dir: p.Dir, Conn: conn, Size: p.Length, Data: p.PayloadLen, Flags: p.Flags, Summary: p.Summary})
			}
		}
	}
	slices.SortStableFunc(res.Packets, func(a, b AppPacket) int { return b.Time.Compare(a.Time) })
	res.InMemory = len(res.Packets)
	if len(res.Packets) > appPacketsMax {
		res.Packets = res.Packets[:appPacketsMax]
	}
	return res
}

func noteOwners(now time.Time, conns []Connection) { cap0.noteOwners(now, conns) }

// AppPackets возвращает перехваченные пакеты программы.
func AppPackets(app string) AppPacketsResult { return cap0.appPackets(app) }
