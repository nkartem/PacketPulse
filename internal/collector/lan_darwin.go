//go:build darwin

package collector

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/net/route"
)

const selfVendor = "Apple (этот Mac)"

// arp -an: "? (192.168.1.1) at 3c:22:fb:12:34:56 on en0 ifscope [ethernet]"
var reARP = regexp.MustCompile(`^\S+ \(([^)]+)\) at (\S+) on (\S+)(.*)$`)

// readARPTable читает ARP-таблицу прямо из ядра (sysctl NET_RT_FLAGS).
// Утилита arp, запущенная из нашей программы, на новых macOS отдаёт пустой
// список, а сам sysctl работает. Если он не сработал, пробуем arp -an.
// Возвращает [ip, mac, интерфейс, "permanent" или ""].
func readARPTable(ctx context.Context) ([][4]string, error) {
	var res [][4]string
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBType(syscall.NET_RT_FLAGS), syscall.RTF_LLINFO)
	if err == nil {
		msgs, err := route.ParseRIB(route.RIBType(syscall.NET_RT_FLAGS), rib)
		if err == nil {
			for _, m := range msgs {
				rm, ok := m.(*route.RouteMessage)
				if !ok || len(rm.Addrs) <= syscall.RTAX_GATEWAY {
					continue
				}
				dst, ok1 := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
				ll, ok2 := rm.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
				if !ok1 || !ok2 || len(ll.Addr) == 0 {
					continue
				}
				name := ll.Name
				if name == "" {
					if ifc, err := net.InterfaceByIndex(ll.Index); err == nil {
						name = ifc.Name
					}
				}
				perm := ""
				if rm.Flags&syscall.RTF_STATIC != 0 {
					perm = "permanent"
				}
				ip := netip.AddrFrom4(dst.IP).String()
				res = append(res, [4]string{ip, net.HardwareAddr(ll.Addr).String(), name, perm})
			}
		}
	}
	if len(res) > 0 {
		return res, nil
	}
	out, err := run(ctx, "/usr/sbin/arp", "-an")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(out, "\n") {
		m := reARP.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || m[2] == "(incomplete)" {
			continue
		}
		res = append(res, [4]string{m[1], m[2], m[3], m[4]})
	}
	return res, nil
}

// gatewayNet: маска, DHCP и DNS из ipconfig и scutil.
func gatewayNet(ctx context.Context, iface string) (mask, dhcp string, dns []string) {
	if out, err := run(ctx, "/usr/sbin/ipconfig", "getsummary", iface); err == nil {
		first := map[string]string{}
		for _, m := range reIPConfig.FindAllStringSubmatch(out, -1) {
			if _, ok := first[m[1]]; !ok {
				first[m[1]] = strings.TrimSpace(m[2])
			}
		}
		dhcp, mask = first["server_identifier"], first["subnet_mask"]
	}
	if out, err := run(ctx, "/usr/sbin/scutil", "--dns"); err == nil {
		seen := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.Contains(k, "nameserver[") {
				v = strings.TrimSpace(v)
				if !seen[v] {
					seen[v] = true
					dns = append(dns, v)
				}
			}
		}
	}
	return mask, dhcp, dns
}

// pingStats пингует роутер системной командой.
func pingStats(ctx context.Context, ip string) (sent, recv int, lo, avg, hi float64) {
	out, _ := run(ctx, "/sbin/ping", "-c", "4", "-i", "0.2", "-t", "3", ip)
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "packets transmitted") {
			f := strings.Fields(line)
			sent, _ = strconv.Atoi(f[0])
			recv, _ = strconv.Atoi(f[3])
		}
		if strings.HasPrefix(line, "round-trip") {
			_, v, _ := strings.Cut(line, "= ")
			p := strings.Split(strings.Fields(v)[0], "/")
			if len(p) >= 3 {
				lo, _ = strconv.ParseFloat(p[0], 64)
				avg, _ = strconv.ParseFloat(p[1], 64)
				hi, _ = strconv.ParseFloat(p[2], 64)
			}
		}
	}
	return sent, recv, lo, avg, hi
}

// traceHops: первые шаги маршрута до 1.1.1.1.
func traceHops(ctx context.Context) []Hop {
	out, _ := run(ctx, "/usr/sbin/traceroute", "-n", "-m", "8", "-q", "1", "-w", "1", "1.1.1.1")
	var hops []Hop
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		h := Hop{N: n}
		if f[1] != "*" {
			h.IP = f[1]
			if len(f) >= 3 {
				h.RTTms, _ = strconv.ParseFloat(f[2], 64)
			}
		}
		hops = append(hops, h)
	}
	return hops
}
