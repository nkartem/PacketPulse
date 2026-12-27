//go:build !darwin

package collector

import (
	"context"
)

// Заглушки для Linux и Windows. Чего нет только на Windows, в net_other.go.
const wifiSupported = false

func readWiFi(ports, hwMACs map[string]string) WiFiInfo {
	return WiFiInfo{Supported: false, Error: "сведения о Wi-Fi пока доступны только на macOS"}
}

func traceHops(ctx context.Context) []Hop { return []Hop{} }

func (c *Collector) Firewall() FirewallInfo {
	return FirewallInfo{Supported: false, Error: "пока доступно только на macOS"}
}

func DataDir() string { return "data" }

func notify(title, text string) {}
