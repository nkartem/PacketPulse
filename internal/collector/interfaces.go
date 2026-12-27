package collector

import (
	"net"
	"net/netip"
	"strings"

	psnet "github.com/shirou/gopsutil/v4/net"
)

// readInterfaces читает список сетевых карт и их счётчики.
// Работает на macOS, Linux и Windows (через стандартную библиотеку и gopsutil).
func readInterfaces() ([]Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	counters := map[string]psnet.IOCountersStat{}
	if stats, err := psnet.IOCounters(true); err == nil {
		for _, s := range stats {
			counters[s.Name] = s
		}
	}

	out := make([]Interface, 0, len(ifaces))
	for _, ifc := range ifaces {
		it := Interface{
			Name:     ifc.Name,
			MAC:      ifc.HardwareAddr.String(),
			MTU:      ifc.MTU,
			Up:       ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0,
			Loopback: ifc.Flags&net.FlagLoopback != 0,
			Flags:    strings.Split(ifc.Flags.String(), "|"),
			Addrs:    []string{},
		}
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				it.Addrs = append(it.Addrs, a.String())
			}
		}
		if c, ok := counters[ifc.Name]; ok {
			it.BytesRecv = c.BytesRecv
			it.BytesSent = c.BytesSent
			it.PacketsRecv = c.PacketsRecv
			it.PacketsSent = c.PacketsSent
			it.ErrIn = c.Errin
			it.ErrOut = c.Errout
		}
		out = append(out, it)
	}
	return out, nil
}

// ownAddrs: адреса этого компьютера и карты, на которых они стоят.
func ownAddrs() map[netip.Addr]string {
	res := map[netip.Addr]string{}
	ifaces, _ := net.Interfaces()
	for _, it := range ifaces {
		addrs, _ := it.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLinkLocalUnicast() {
				res[p.Addr().Unmap()] = it.Name
			}
		}
	}
	return res
}

// loopIface: внутренняя карта, пакеты через неё не выходят из компьютера.
func loopIface(name string) bool { return name == "lo0" || name == "lo" }
