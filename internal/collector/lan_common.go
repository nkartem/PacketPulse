//go:build darwin || linux

package collector

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Список устройств и сведения о роутере: общая часть. У каждой ОС свои
// readARPTable, gatewayNet и pingStats.

const lanSupported = true

func parseAddr(s string) (netip.Addr, error) { return netip.ParseAddr(stripZone(s)) }

// lanSelf возвращает интерфейс по умолчанию и его IPv4-адрес с маской.
func (c *Collector) lanSelf(snap Snapshot) (Interface, netip.Prefix, bool) {
	for _, it := range snap.Interfaces {
		if it.Name != snap.Network.DefaultInterface {
			continue
		}
		for _, a := range it.Addrs {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
				return it, p, true
			}
		}
	}
	return Interface{}, netip.Prefix{}, false
}

// LAN собирает живой список устройств: ARP-таблица ядра плюс всё, что агент
// узнал при поиске и из захвата пакетов (см. lanstore.go).
func (c *Collector) LAN() LANInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap := c.Snapshot()
	info := LANInfo{Supported: true, Interface: snap.Network.DefaultInterface, Devices: []Device{}}
	self, selfP, hasSelf := c.lanSelf(snap)
	if hasSelf {
		info.Subnet = selfP.Masked().String()
	}

	inARP := map[string]bool{}
	entries, err := readARPTable(ctx)
	if err != nil {
		info.Error = "ARP: " + err.Error()
	}
	for _, e := range entries {
		ip, mac, iface := e[0], normMAC(e[1]), e[2]
		a, err := netip.ParseAddr(ip)
		if err != nil || a.IsMulticast() || mac == "ff:ff:ff:ff:ff:ff" || strings.HasSuffix(ip, ".255") {
			continue // широковещательные и multicast-записи это не устройства
		}
		inARP[ip] = true
		noteDevice(ip, mac, iface, "", "arp")
		d := Device{IP: ip, MAC: mac, Interface: iface, Permanent: strings.Contains(e[3], "permanent"),
			RandomMAC: isRandomMAC(mac), IsRouter: ip == snap.Network.Gateway}
		info.Devices = append(info.Devices, d)
	}

	// Сам компьютер: его в ARP-таблице нет.
	if hasSelf && !inARP[selfP.Addr().String()] {
		host, _ := os.Hostname()
		ip := selfP.Addr().String()
		noteDevice(ip, self.MAC, self.Name, "", "self")
		info.Devices = append(info.Devices, Device{IP: ip, MAC: self.MAC, Interface: self.Name, Hostname: host,
			Vendor: selfVendor, RandomMAC: isRandomMAC(self.MAC), IsSelf: true})
	}

	var pfx netip.Prefix
	if hasSelf {
		pfx = selfP.Masked()
	}
	info.Devices = mergeLAN(info.Devices, inARP, pfx, snap.Network.Gateway)
	for i := range info.Devices {
		d := &info.Devices[i]
		d.Custom = c.deviceName(d.MAC)
		d.Mark = c.deviceMark(d.MAC)
		if d.Vendor == "" {
			d.Vendor = vendorOf(d.MAC)
		}
		if d.Hostname == "" {
			d.Hostname = c.ReverseDNS(d.IP)
		}
		d.FP = fingerprintOf(d.MAC)
		applyDevID(d) // то, что выведено по трафику устройства (если есть)
		if host, vendor := dhcpInfo(d.MAC); host != "" || vendor != "" {
			if d.Name == "" {
				d.Name = host // имя из DHCP, как в списке клиентов роутера
			}
			applyDHCPVendor(d, vendor) // vendor class помогает с типом/ОС
		}
		applyAbout(d, c.deviceAbout(*d)) // что устройство само сказало при проверке
		if m := c.deviceModel(d.MAC); m != "" {
			if d.FP == nil {
				d.FP = &Fingerprint{}
			}
			d.CustomModel, d.FP.Model = m, m
		}
		if t := c.deviceType(d.MAC); t != "" {
			applyManualType(d, t) // тип, заданный вручную, важнее автоопределённого
		}
		d.Check = c.checkBrief(*d)
		applyCamera(d, c.deviceCheck(*d)) // похоже ли на камеру и почему
		if d.Online {
			info.Online++
		}
	}
	scanInfo(&info)
	info.AutoCheckCan, info.AutoCheck = c.autoCheck(info)
	return info
}

// ScanLAN запускает поиск устройств в подсети. false, если поиск уже идёт
// или компьютер не подключён к сети.
func (c *Collector) ScanLAN() bool {
	_, p, ok := c.lanSelf(c.Snapshot())
	if !ok {
		return false
	}
	return sweep(p, nil)
}

// LANAuto отдаёт список и сам запускает поиск, если давно не искали.
func (c *Collector) LANAuto() LANInfo {
	if wantAutoScan() {
		c.ScanLAN()
	}
	info := c.LAN()
	go c.FingerprintLAN(info.Devices) // в фоне опрашиваем устройства, у которых паспорт устарел
	return info
}

// Router собирает сведения о шлюзе: MAC, производитель, пинг, открытые порты.
func (c *Collector) Router() RouterInfo {
	snap := c.Snapshot()
	r := RouterInfo{Supported: true, IP: snap.Network.Gateway, Interface: snap.Network.DefaultInterface, Port: snap.Network.DefaultPort, OpenPorts: []PortChk{}}
	if r.IP == "" {
		r.Error = "нет маршрута по умолчанию: компьютер не подключён к сети"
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

	r.SubnetMask, r.DHCPServer, r.DNS = gatewayNet(ctx, r.Interface)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.PingSent, r.PingRecv, r.PingMin, r.PingAvg, r.PingMax = pingStats(ctx, r.IP)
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
