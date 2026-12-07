//go:build darwin

package collector

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const wifiSupported = true

func run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

// readHardwarePorts возвращает соответствие "en0" -> "Wi-Fi".
func readHardwarePorts() (ports map[string]string, macs map[string]string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ports, macs = map[string]string{}, map[string]string{}
	out, err := run(ctx, "/usr/sbin/networksetup", "-listallhardwareports")
	if err != nil {
		return
	}
	var port, dev string
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "Hardware Port: "):
			port = strings.TrimPrefix(line, "Hardware Port: ")
		case strings.HasPrefix(line, "Device: "):
			dev = strings.TrimPrefix(line, "Device: ")
			ports[dev] = port
		case strings.HasPrefix(line, "Ethernet Address: "):
			macs[dev] = strings.TrimPrefix(line, "Ethernet Address: ")
		}
	}
	return
}

// readDefaultRoute узнаёт интерфейс и шлюз маршрута по умолчанию.
func readDefaultRoute() (iface, gateway string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := run(ctx, "/sbin/route", "-n", "get", "default")
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch k {
		case "interface":
			iface = strings.TrimSpace(v)
		case "gateway":
			gateway = strings.TrimSpace(v)
		}
	}
	return
}

// readWiFi собирает сведения о Wi-Fi из system_profiler, ipconfig и networksetup.
func readWiFi(ports, hwMACs map[string]string) WiFiInfo {
	info := WiFiInfo{Supported: true, UpdatedAt: time.Now()}

	for dev, port := range ports {
		if port == "Wi-Fi" || port == "AirPort" {
			info.Interface = dev
			info.HardwareMAC = hwMACs[dev]
		}
	}
	if info.Interface == "" {
		info.Error = "адаптер Wi-Fi не найден"
		return info
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if out, err := run(ctx, "/usr/sbin/networksetup", "-getairportpower", info.Interface); err == nil {
		info.PowerOn = strings.HasSuffix(strings.TrimSpace(out), "On")
	}

	parseSystemProfiler(ctx, &info)
	parseIPConfig(ctx, &info)
	applyHelper(&info)
	if info.Redacted && os.Geteuid() == 0 {
		parseWdutil(ctx, &info)
	}

	if ifc, err := net.InterfaceByName(info.Interface); err == nil {
		if info.CurrentMAC == "" {
			info.CurrentMAC = ifc.HardwareAddr.String()
		}
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				ip, _, _ := net.ParseCIDR(a.String())
				if ip == nil {
					continue
				}
				if ip.To4() != nil {
					if !contains(info.IPv4, ip.String()) {
						info.IPv4 = append(info.IPv4, ip.String())
					}
				} else {
					info.IPv6 = append(info.IPv6, a.String())
				}
			}
		}
	}
	return info
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

type spNetwork struct {
	Name     string `json:"_name"`
	Channel  string `json:"spairport_network_channel"`
	Country  string `json:"spairport_network_country_code"`
	MCS      *int   `json:"spairport_network_mcs"`
	PHYMode  string `json:"spairport_network_phymode"`
	Rate     int    `json:"spairport_network_rate"`
	Security string `json:"spairport_security_mode"`
	Signal   string `json:"spairport_signal_noise"`
}

type spInterface struct {
	Name           string      `json:"_name"`
	Current        *spNetwork  `json:"spairport_current_network_information"`
	Others         []spNetwork `json:"spairport_airport_other_local_wireless_networks"`
	Status         string      `json:"spairport_status_information"`
	Channels       []string    `json:"spairport_supported_channels"`
	PHYModes       string      `json:"spairport_supported_phymodes"`
	CardType       string      `json:"spairport_wireless_card_type"`
	Country        string      `json:"spairport_wireless_country_code"`
	Firmware       string      `json:"spairport_wireless_firmware_version"`
	Locale         string      `json:"spairport_wireless_locale"`
	MAC            string      `json:"spairport_wireless_mac_address"`
	CapsAirDrop    string      `json:"spairport_caps_airdrop"`
	CapsAutoUnlock string      `json:"spairport_caps_autounlock"`
	CapsWoW        string      `json:"spairport_caps_wow"`
}

func parseSystemProfiler(ctx context.Context, info *WiFiInfo) {
	out, err := run(ctx, "/usr/sbin/system_profiler", "SPAirPortDataType", "-json")
	if err != nil {
		info.Error = "system_profiler: " + err.Error()
		return
	}
	var doc struct {
		Items []struct {
			Interfaces []spInterface     `json:"spairport_airport_interfaces"`
			Software   map[string]string `json:"spairport_software_information"`
		} `json:"SPAirPortDataType"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Items) == 0 {
		info.Error = "не удалось разобрать system_profiler"
		return
	}
	info.CoreWLANVersion = doc.Items[0].Software["spairport_corewlan_version"]

	for _, it := range doc.Items[0].Interfaces {
		if it.Name != info.Interface {
			continue
		}
		info.Status = strings.TrimPrefix(it.Status, "spairport_status_")
		info.Connected = info.Status == "connected"
		info.SupportedChannels = it.Channels
		info.SupportedPHYModes = it.PHYModes
		info.CountryCode = it.Country
		info.Locale = it.Locale
		info.Firmware = strings.TrimSpace(it.Firmware)
		info.CurrentMAC = it.MAC
		info.CardType, info.Vendor = cardType(it.CardType)
		for name, v := range map[string]string{"AirDrop": it.CapsAirDrop, "Auto Unlock": it.CapsAutoUnlock, "Wake on Wireless": it.CapsWoW} {
			if v == "spairport_caps_supported" {
				info.Capabilities = append(info.Capabilities, name)
			}
		}

		if c := it.Current; c != nil && info.Connected {
			info.SSID = c.Name
			info.Channel, info.Band, info.Width = splitChannel(c.Channel)
			info.PHYMode = c.PHYMode
			info.Security = securityName(c.Security)
			info.TxRateMbps = c.Rate
			info.MCS = c.MCS
			info.NetCountry = c.Country
			info.RSSI, info.Noise = parseSignal(c.Signal)
			if info.RSSI != nil && info.Noise != nil {
				snr := *info.RSSI - *info.Noise
				info.SNR = &snr
			}
			if info.RSSI != nil {
				q := min(100, max(0, 2*(*info.RSSI+100)))
				info.Quality = &q
			}
		}
		for _, o := range it.Others {
			n := WiFiNetwork{SSID: o.Name, PHYMode: o.PHYMode, Security: securityName(o.Security)}
			n.Channel, n.Band, n.Width = splitChannel(o.Channel)
			n.RSSI, n.Noise = parseSignal(o.Signal)
			info.Nearby = append(info.Nearby, n)
		}
	}
}

var reIPConfig = regexp.MustCompile(`(?m)^\s*([A-Za-z_ ]+?)\s*(?:\([a-z0-9_]+\))?\s*:\s*(.*)$`)

func parseIPConfig(ctx context.Context, info *WiFiInfo) {
	out, err := run(ctx, "/usr/sbin/ipconfig", "getsummary", info.Interface)
	if err != nil {
		return
	}
	first := map[string]string{}
	for _, m := range reIPConfig.FindAllStringSubmatch(out, -1) {
		k, v := m[1], strings.TrimSpace(m[2])
		if _, ok := first[k]; !ok && v != "" && v != "<array> {" && v != "<dictionary> {" {
			first[k] = v
		}
	}
	trimSet := func(s string) string { return strings.Trim(s, "{} ") }

	if v := first["SSID"]; v != "" && (info.SSID == "" || info.SSID == "<redacted>") {
		info.SSID = v
	}
	info.BSSID = first["BSSID"]
	info.Redacted = info.SSID == "<redacted>" || info.BSSID == "<redacted>"
	if v := first["Security"]; v != "" {
		info.Security = strings.ReplaceAll(v, "_", " ") + " · " + info.Security
		info.Security = strings.TrimSuffix(info.Security, " · ")
	}
	info.ConfigMethod = first["ConfigMethod"]
	info.Router = first["Router"]
	info.LeaseStart = first["LeaseStartTime"]
	info.LeaseEnd = first["LeaseExpirationTime"]
	info.DHCPServer = first["server_identifier"]
	info.SubnetMask = first["subnet_mask"]
	if dns := trimSet(first["domain_name_server"]); dns != "" {
		info.DNS = strings.Fields(strings.ReplaceAll(dns, ",", " "))
	}
}

// "108 (5GHz, 80MHz)" -> "108", "5GHz", "80MHz"
func splitChannel(s string) (ch, band, width string) {
	ch, rest, _ := strings.Cut(s, " ")
	rest = strings.Trim(rest, "()")
	parts := strings.Split(rest, ",")
	if len(parts) > 0 {
		band = strings.TrimSpace(parts[0])
	}
	if len(parts) > 1 {
		width = strings.TrimSpace(parts[1])
	}
	return
}

// "-69 dBm / -94 dBm" -> -69, -94
func parseSignal(s string) (rssi, noise *int) {
	a, b, ok := strings.Cut(s, "/")
	if !ok {
		return nil, nil
	}
	if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(a), "dBm"))); err == nil {
		rssi = &v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(b), "dBm"))); err == nil {
		noise = &v
	}
	return
}

func securityName(s string) string {
	// macOS иногда пишет префикс с опечаткой: "pairport_security_mode_".
	s = strings.TrimPrefix(strings.TrimPrefix(s, "s"), "pairport_security_mode_")
	if s == "" {
		return ""
	}
	r := strings.NewReplacer("wpa3", "WPA3", "wpa2", "WPA2", "wpa", "WPA", "wep", "WEP",
		"personal", "Personal", "enterprise", "Enterprise", "mixed", "(mixed)", "transition", "Transition", "none", "открытая", "_", " ")
	return r.Replace(s)
}

var vendors = map[string]string{"0x14E4": "Broadcom", "0x168C": "Qualcomm Atheros", "0x8086": "Intel", "0x106B": "Apple"}

func cardType(s string) (string, string) {
	s = strings.TrimPrefix(s, "spairport_wireless_card_type_")
	s = strings.Replace(s, "wifi", "Wi-Fi", 1)
	vendor := ""
	if i := strings.Index(s, "(0x"); i >= 0 {
		id, _, _ := strings.Cut(s[i+1:], ",")
		vendor = vendors["0x"+strings.ToUpper(strings.TrimPrefix(id, "0x"))]
	}
	return s, vendor
}

// parseWdutil: агент запущен от root, поэтому можно спросить wdutil,
// который на части версий macOS показывает SSID и BSSID без скрытия.
func parseWdutil(ctx context.Context, info *WiFiInfo) {
	out, err := run(ctx, "/usr/bin/wdutil", "info")
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if v == "" || v == "<redacted>" || v == "None" {
			continue
		}
		switch k {
		case "SSID":
			if info.SSID == "" || info.SSID == "<redacted>" {
				info.SSID = v
			}
		case "BSSID":
			if info.BSSID == "" || info.BSSID == "<redacted>" {
				info.BSSID = v
			}
		}
	}
	info.Redacted = info.SSID == "<redacted>" || info.BSSID == "<redacted>"
}
