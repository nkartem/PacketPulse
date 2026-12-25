package collector

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nkartem/PacketPulse/internal/brand"
)

// extras хранит то, что нужно для Wi-Fi, соединений и обратного DNS.
type extras struct {
	mu        sync.Mutex
	ports     map[string]string // en0 -> Wi-Fi
	hwMACs    map[string]string
	portsTime time.Time

	wifi        WiFiInfo
	wifiLoading bool

	connPrev map[string]connSample

	dns        map[string]string // ip -> имя ("" если не нашли)
	dnsPending map[string]bool
}

type connSample struct {
	t                 time.Time
	bytesIn, bytesOut uint64
}

func (c *Collector) hardwarePorts() map[string]string {
	c.ex.mu.Lock()
	defer c.ex.mu.Unlock()
	if c.ex.ports == nil || time.Since(c.ex.portsTime) > time.Minute {
		c.ex.ports, c.ex.hwMACs = readHardwarePorts()
		c.ex.portsTime = time.Now()
	}
	return c.ex.ports
}

// WiFi возвращает сведения о Wi-Fi. system_profiler работает несколько секунд,
// поэтому данные кешируются и обновляются в фоне не чаще раза в 8 секунд.
func (c *Collector) WiFi() WiFiInfo {
	c.hardwarePorts()
	c.ex.mu.Lock()
	cached := c.ex.wifi
	stale := time.Since(cached.UpdatedAt) > 8*time.Second
	empty := cached.UpdatedAt.IsZero()
	if stale && !c.ex.wifiLoading {
		c.ex.wifiLoading = true
		ports, macs := c.ex.ports, c.ex.hwMACs
		done := make(chan struct{})
		go func() {
			w := readWiFi(ports, macs)
			c.guard.observe(time.Now(), &w)
			c.ex.mu.Lock()
			c.ex.wifi, c.ex.wifiLoading = w, false
			c.ex.mu.Unlock()
			close(done)
		}()
		if empty {
			c.ex.mu.Unlock()
			<-done
			c.ex.mu.Lock()
			cached = c.ex.wifi
		}
	}
	c.ex.mu.Unlock()

	// Скорость берём из последнего замера сетевых карт.
	for _, it := range c.Snapshot().Interfaces {
		if it.Name == cached.Interface {
			cached.RxBps, cached.TxBps = it.RxBps, it.TxBps
		}
	}
	return cached
}

// ConnectionsResult это ответ для окна "куда уходят пакеты".
type ConnectionsResult struct {
	Supported   bool         `json:"supported"`
	Connections []Connection `json:"connections"`
	Error       string       `json:"error,omitempty"`
}

// Connections собирает соединения для набора процессов.
func (c *Collector) Connections(pids []int) ConnectionsResult {
	res := ConnectionsResult{Supported: connectionsSupported, Connections: []Connection{}}
	now := time.Now()
	var errs []string
	for _, pid := range pids {
		conns, err := readConnections(pid)
		if err != nil {
			errs = append(errs, fmt.Sprintf("PID %d: %v", pid, err))
			continue
		}
		res.Connections = append(res.Connections, conns...)
	}
	if len(errs) > 0 && len(res.Connections) == 0 {
		res.Error = strings.Join(errs, "; ")
	}

	c.ex.mu.Lock()
	if c.ex.connPrev == nil {
		c.ex.connPrev = map[string]connSample{}
	}
	for i := range res.Connections {
		cn := &res.Connections[i]
		key := fmt.Sprintf("%d|%s|%s|%s|%s|%s", cn.PID, cn.Proto, cn.LocalAddr, cn.LocalPort, cn.RemoteAddr, cn.RemotePort)
		if p, ok := c.ex.connPrev[key]; ok {
			dt := now.Sub(p.t).Seconds()
			if dt > 0.5 && dt < 30 {
				cn.RxBps = rate(cn.BytesIn, p.bytesIn, dt)
				cn.TxBps = rate(cn.BytesOut, p.bytesOut, dt)
			}
		}
		c.ex.connPrev[key] = connSample{t: now, bytesIn: cn.BytesIn, bytesOut: cn.BytesOut}
		cn.Scope = scopeOf(cn.RemoteAddr)
		cn.Service = serviceName(cn.Proto, cn.RemotePort, cn.LocalPort)
		cn.Site, cn.SiteSource = siteName(cn.Proto, cn.LocalAddr, cn.LocalPort, cn.RemoteAddr, cn.RemotePort)
		cn.Brand, _ = brand.Of(cmp.Or(cn.Site, cn.RemoteHost), "")
	}
	for k, v := range c.ex.connPrev {
		if now.Sub(v.t) > time.Minute {
			delete(c.ex.connPrev, k)
		}
	}
	c.ex.mu.Unlock()

	for i := range res.Connections {
		cn := &res.Connections[i]
		if cn.Scope == "internet" || cn.Scope == "lan" {
			cn.RemoteHost = c.ReverseDNS(cn.RemoteAddr)
		}
	}

	sort.Slice(res.Connections, func(i, j int) bool {
		a, b := res.Connections[i], res.Connections[j]
		if a.RxBps+a.TxBps != b.RxBps+b.TxBps {
			return a.RxBps+a.TxBps > b.RxBps+b.TxBps
		}
		return a.BytesIn+a.BytesOut > b.BytesIn+b.BytesOut
	})
	return res
}

// KnownHost возвращает имя сервера из уже полученных ответов обратного DNS и
// ничего не спрашивает.
func (c *Collector) KnownHost(ip string) string {
	c.ex.mu.Lock()
	defer c.ex.mu.Unlock()
	return c.ex.dns[ip]
}

// ReverseDNS отдаёт имя из кеша, а если его нет, ищет в фоне:
// имя появится при следующем обновлении окна.
func (c *Collector) ReverseDNS(ip string) string {
	c.ex.mu.Lock()
	defer c.ex.mu.Unlock()
	if c.ex.dns == nil {
		c.ex.dns, c.ex.dnsPending = map[string]string{}, map[string]bool{}
	}
	if name, ok := c.ex.dns[ip]; ok {
		return name
	}
	if !c.ex.dnsPending[ip] && len(c.ex.dnsPending) < 32 {
		c.ex.dnsPending[ip] = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			name := ""
			if names, err := net.DefaultResolver.LookupAddr(ctx, strings.Split(ip, "%")[0]); err == nil && len(names) > 0 {
				name = strings.TrimSuffix(names[0], ".")
			}
			c.ex.mu.Lock()
			c.ex.dns[ip] = name
			delete(c.ex.dnsPending, ip)
			c.ex.mu.Unlock()
		}()
	}
	return ""
}

func scopeOf(addr string) string {
	if addr == "" || addr == "*" {
		return "any"
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return "any"
	}
	switch {
	case ip.IsLoopback():
		return "local"
	case ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "multicast"
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		return "lan"
	case ip.IsUnspecified():
		return "any"
	}
	return "internet"
}

var services = map[string]string{
	"20": "FTP", "21": "FTP", "22": "SSH", "25": "SMTP", "53": "DNS", "67": "DHCP", "68": "DHCP",
	"80": "HTTP", "110": "POP3", "123": "NTP", "137": "NetBIOS", "138": "NetBIOS", "143": "IMAP",
	"443": "HTTPS", "465": "SMTPS", "500": "IPsec", "587": "SMTP", "853": "DNS over TLS",
	"993": "IMAPS", "995": "POP3S", "1194": "OpenVPN", "1900": "SSDP/UPnP", "3478": "STUN/TURN",
	"3389": "RDP", "4500": "IPsec NAT-T", "5223": "Apple Push", "5228": "Google Play/FCM",
	"5353": "mDNS/Bonjour", "5355": "LLMNR", "7000": "AirPlay", "8080": "HTTP (alt)",
	"8443": "HTTPS (alt)", "51820": "WireGuard",
}

func serviceName(proto, remotePort, localPort string) string {
	if strings.HasPrefix(proto, "udp") && remotePort == "443" {
		return "QUIC / HTTP3"
	}
	if s, ok := services[remotePort]; ok {
		return s
	}
	if s, ok := services[localPort]; ok {
		return s
	}
	return ""
}
