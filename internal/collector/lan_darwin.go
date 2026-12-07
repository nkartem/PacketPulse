//go:build darwin

package collector

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/route"
)

const lanSupported = true

func parseAddr(s string) (netip.Addr, error) { return netip.ParseAddr(stripZone(s)) }

// arp -an: "? (192.168.1.1) at 3c:22:fb:12:34:56 on en0 ifscope [ethernet]"
var reARP = regexp.MustCompile(`^\S+ \(([^)]+)\) at (\S+) on (\S+)(.*)$`)

// LAN читает ARP-таблицу: это устройства, с которыми Mac недавно общался.
func (c *Collector) LAN() LANInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap := c.Snapshot()
	info := LANInfo{Supported: true, Interface: snap.Network.DefaultInterface, Devices: []Device{}}

	entries, err := readARPTable(ctx)
	if err != nil {
		info.Error = "ARP: " + err.Error()
		return info
	}
	seen := map[string]bool{}
	for _, e := range entries {
		ip, mac, iface, rest := e[0], normMAC(e[1]), e[2], e[3]
		a, err := netip.ParseAddr(ip)
		if err != nil || a.IsMulticast() || mac == "ff:ff:ff:ff:ff:ff" || strings.HasSuffix(ip, ".255") {
			continue // широковещательные и multicast-записи это не устройства
		}
		d := Device{IP: ip, MAC: mac, Interface: iface, Permanent: strings.Contains(rest, "permanent"),
			RandomMAC: isRandomMAC(mac), IsRouter: ip == snap.Network.Gateway}
		d.Vendor = vendorOf(mac)
		d.Hostname = c.reverseDNS(ip)
		seen[ip] = true
		info.Devices = append(info.Devices, d)
	}

	// Добавляем сам Mac: его в ARP-таблице нет.
	for _, it := range snap.Interfaces {
		if it.Name != info.Interface {
			continue
		}
		for _, a := range it.Addrs {
			p, err := netip.ParsePrefix(a)
			if err != nil || !p.Addr().Is4() {
				continue
			}
			info.Subnet = p.Masked().String()
			if !seen[p.Addr().String()] {
				host, _ := os.Hostname()
				info.Devices = append([]Device{{IP: p.Addr().String(), MAC: it.MAC, Interface: it.Name, Hostname: host,
					Vendor: "Apple (этот Mac)", RandomMAC: isRandomMAC(it.MAC), IsSelf: true}}, info.Devices...)
			}
		}
	}
	return info
}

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

// Router собирает сведения о шлюзе: MAC, производитель, пинг, открытые порты.
func (c *Collector) Router() RouterInfo {
	snap := c.Snapshot()
	r := RouterInfo{Supported: true, IP: snap.Network.Gateway, Interface: snap.Network.DefaultInterface, Port: snap.Network.DefaultPort, OpenPorts: []PortChk{}}
	if r.IP == "" {
		r.Error = "нет маршрута по умолчанию: Mac не подключён к сети"
		return r
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	for _, d := range c.LAN().Devices {
		if d.IP == r.IP {
			r.MAC, r.Vendor, r.RandomMAC = d.MAC, d.Vendor, d.RandomMAC
		}
	}
	if names, err := net.DefaultResolver.LookupAddr(ctx, r.IP); err == nil && len(names) > 0 {
		r.Hostname = strings.TrimSuffix(names[0], ".")
	}

	// DHCP, маска и DNS: из ipconfig
	if out, err := run(ctx, "/usr/sbin/ipconfig", "getsummary", r.Interface); err == nil {
		first := map[string]string{}
		for _, m := range reIPConfig.FindAllStringSubmatch(out, -1) {
			if _, ok := first[m[1]]; !ok {
				first[m[1]] = strings.TrimSpace(m[2])
			}
		}
		r.DHCPServer, r.SubnetMask = first["server_identifier"], first["subnet_mask"]
	}
	if out, err := run(ctx, "/usr/sbin/scutil", "--dns"); err == nil {
		seen := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.Contains(k, "nameserver[") {
				v = strings.TrimSpace(v)
				if !seen[v] {
					seen[v] = true
					r.DNS = append(r.DNS, v)
				}
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		out, _ := run(ctx, "/sbin/ping", "-c", "4", "-i", "0.2", "-t", "3", r.IP)
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "packets transmitted") {
				f := strings.Fields(line)
				r.PingSent, _ = strconv.Atoi(f[0])
				r.PingRecv, _ = strconv.Atoi(f[3])
			}
			if strings.HasPrefix(line, "round-trip") {
				_, v, _ := strings.Cut(line, "= ")
				p := strings.Split(strings.Fields(v)[0], "/")
				if len(p) >= 3 {
					r.PingMin, _ = strconv.ParseFloat(p[0], 64)
					r.PingAvg, _ = strconv.ParseFloat(p[1], 64)
					r.PingMax, _ = strconv.ParseFloat(p[2], 64)
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		ports := []struct {
			p int
			s string
		}{{22, "SSH"}, {23, "Telnet"}, {53, "DNS"}, {80, "HTTP (веб-интерфейс)"}, {443, "HTTPS (веб-интерфейс)"}, {8080, "HTTP (alt)"}, {8443, "HTTPS (alt)"}, {5000, "UPnP"}}
		res := make([]PortChk, len(ports))
		var pw sync.WaitGroup
		for i, p := range ports {
			pw.Add(1)
			go func(i int, p int, s string) {
				defer pw.Done()
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(r.IP, strconv.Itoa(p)), 700*time.Millisecond)
				if err == nil {
					conn.Close()
				}
				res[i] = PortChk{Port: p, Service: s, Open: err == nil}
			}(i, p.p, p.s)
		}
		pw.Wait()
		r.OpenPorts = res
	}()
	wg.Wait()
	for _, p := range r.OpenPorts {
		if p.Open && (p.Port == 80 || p.Port == 443) && r.WebURL == "" {
			scheme := map[int]string{80: "http", 443: "https"}[p.Port]
			r.WebURL = fmt.Sprintf("%s://%s", scheme, r.IP)
		}
	}
	return r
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
