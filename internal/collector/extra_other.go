//go:build !darwin

package collector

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
