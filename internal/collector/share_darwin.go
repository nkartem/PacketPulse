//go:build darwin

package collector

import (
	"cmp"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

const leasesFile = "/var/db/dhcpd_leases"

// Share узнаёт, раздаёт ли Mac интернет и кто к нему подключён.
func (c *Collector) Share() ShareInfo {
	snap := c.Snapshot()
	res := ShareInfo{Supported: true, Over: []string{}, Clients: []ShareClient{},
		From: snap.Network.DefaultInterface, FromPort: snap.Network.DefaultPort}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ifaces, err := net.Interfaces()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	var self netip.Prefix
	for _, it := range ifaces {
		if !isShareBridge(it.Name) || it.Flags&net.FlagUp == 0 {
			continue
		}
		p, ok := ipv4Of(it)
		if !ok {
			continue
		}
		out, err := run(ctx, "/sbin/ifconfig", it.Name)
		if err != nil {
			res.Error = "ifconfig: " + err.Error()
			continue
		}
		members := shareMembers(bridgeMembers(out))
		if len(members) == 0 {
			continue
		}
		res.Active, res.Iface, res.Addr, res.Error, self = true, it.Name, p.Addr().String(), "", p
		ports := map[string]string{}
		for _, s := range snap.Interfaces {
			ports[s.Name] = s.HardwarePort
		}
		for _, m := range members {
			port := cmp.Or(ports[m], m)
			if strings.HasPrefix(m, "ap") { // точка доступа, которую поднял сам Mac
				port = "Wi-Fi"
			}
			if !slices.Contains(res.Over, port) {
				res.Over = append(res.Over, port)
			}
		}
		break
	}
	if !res.Active {
		return res
	}

	entries, err := readARPTable(ctx)
	if err != nil {
		res.Error = "ARP: " + err.Error()
	}
	names := readLeases()
	for _, e := range entries {
		a, err := netip.ParseAddr(e[0])
		mac := normMAC(e[1])
		if err != nil || e[2] != res.Iface || a == self.Addr() || a.IsMulticast() || mac == "ff:ff:ff:ff:ff:ff" || !self.Masked().Contains(a) {
			continue
		}
		host, _ := dhcpInfo(mac)
		res.Clients = append(res.Clients, ShareClient{IP: e[0], MAC: mac, Name: cmp.Or(c.deviceName(mac), names[e[0]], host), Vendor: vendorOf(mac)})
	}
	slices.SortFunc(res.Clients, func(a, b ShareClient) int {
		return netip.MustParseAddr(a.IP).Compare(netip.MustParseAddr(b.IP))
	})
	return res
}

func ipv4Of(it net.Interface) (netip.Prefix, bool) {
	addrs, _ := it.Addrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

func readLeases() map[string]string {
	f, err := os.Open(leasesFile)
	if err != nil {
		return nil // раздачу ни разу не включали
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 1<<20))
	return parseLeases(string(b))
}
