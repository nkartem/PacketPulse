//go:build !darwin

package collector

import (
	"context"
	"net/netip"
)

// Заглушки для Linux и Windows.
const (
	wifiSupported        = false
	connectionsSupported = false
)

func readHardwarePorts() (map[string]string, map[string]string) {
	return map[string]string{}, map[string]string{}
}

func readDefaultRoute() (string, string) { return "", "" }

func readWiFi(ports, hwMACs map[string]string) WiFiInfo {
	return WiFiInfo{Supported: false, Error: "сведения о Wi-Fi пока доступны только на macOS"}
}

func readConnections(pid int) ([]Connection, error) { return nil, ErrNotSupported }

const lanSupported = false

func parseAddr(s string) (netip.Addr, error) { return netip.ParseAddr(stripZone(s)) }

func (c *Collector) LAN() LANInfo {
	return LANInfo{Supported: false, Error: "пока доступно только на macOS", Devices: []Device{}}
}

func (c *Collector) ScanLAN() bool    { return false }
func (c *Collector) LANAuto() LANInfo { return c.LAN() }

func (c *Collector) Router() RouterInfo {
	return RouterInfo{Supported: false, Error: "пока доступно только на macOS"}
}

func traceHops(ctx context.Context) []Hop { return nil }

func (c *Collector) Firewall() FirewallInfo {
	return FirewallInfo{Supported: false, Error: "пока доступно только на macOS"}
}

func (c *Collector) IfaceDetail(name string) IfaceDetail {
	return IfaceDetail{Supported: false, Name: name, Error: "пока доступно только на macOS"}
}

func readAllConnections() ([]Connection, error) { return nil, ErrNotSupported }

func DataDir() string { return "data" }

func notify(title, text string) {}
