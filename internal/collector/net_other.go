//go:build !darwin && !linux

package collector

import "net/netip"

// Заглушки для Windows: на macOS и Linux это уже есть.
const (
	connectionsSupported = false
	lanSupported         = false
)

func readHardwarePorts() (map[string]string, map[string]string) {
	return map[string]string{}, map[string]string{}
}

func readDefaultRoute() (string, string) { return "", "" }

func readConnections(pid int) ([]Connection, error) { return nil, ErrNotSupported }

func readAllConnections() ([]Connection, error) { return nil, ErrNotSupported }

func parseAddr(s string) (netip.Addr, error) { return netip.ParseAddr(stripZone(s)) }

func (c *Collector) LAN() LANInfo {
	return LANInfo{Supported: false, Error: "пока доступно только на macOS и Linux", Devices: []Device{}}
}

func (c *Collector) ScanLAN() bool    { return false }
func (c *Collector) LANAuto() LANInfo { return c.LAN() }

func (c *Collector) Router() RouterInfo {
	return RouterInfo{Supported: false, Error: "пока доступно только на macOS и Linux"}
}

func (c *Collector) IfaceDetail(name string) IfaceDetail {
	return IfaceDetail{Supported: false, Name: name, Error: "пока доступно только на macOS и Linux"}
}
