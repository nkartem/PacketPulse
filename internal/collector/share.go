package collector

import (
	"net/netip"
	"strings"
)

// «Телефон через Mac»: владелец сам включает в macOS «Общий доступ к
// интернету» и подключает к Mac телефон. Его трафик идёт через отдельную
// карту (обычно bridge100), её и можно слушать на вкладке «Пакеты». Агент
// только смотрит, включена ли раздача и кто подключён, и ничего не меняет.

// ShareClient это устройство, которое получает интернет от этого Mac.
type ShareClient struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Name   string `json:"name,omitempty"`
	Vendor string `json:"vendor,omitempty"`
}

// ShareInfo это состояние раздачи.
type ShareInfo struct {
	Supported bool          `json:"supported"`
	Active    bool          `json:"active"`
	Iface     string        `json:"iface,omitempty"` // карта раздачи
	Addr      string        `json:"addr,omitempty"`  // адрес Mac на ней
	Over      []string      `json:"over"`            // через что раздаёт: Wi-Fi, USB…
	From      string        `json:"from,omitempty"`  // откуда интернет у самого Mac: en0
	FromPort  string        `json:"fromPort,omitempty"`
	Clients   []ShareClient `json:"clients"`
	Error     string        `json:"error,omitempty"`
}

// bridgeMembers читает из вывода ifconfig карты, объединённые в мост:
// «	member: ap1 flags=3<LEARNING,DISCOVER>».
func bridgeMembers(out string) (res []string) {
	for line := range strings.Lines(out) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "member:" {
			res = append(res, f[1])
		}
	}
	return res
}

// shareMembers оставляет карты раздачи. Такие же мосты macOS создаёт для
// виртуальных машин, но в них только карты vmenet: это не раздача.
func shareMembers(members []string) (res []string) {
	for _, m := range members {
		if !strings.HasPrefix(m, "vmenet") {
			res = append(res, m)
		}
	}
	return res
}

// isShareBridge: мосты раздачи нумеруются со 100, bridge0 это Thunderbolt.
func isShareBridge(name string) bool {
	n, ok := strings.CutPrefix(name, "bridge")
	return ok && len(n) >= 3 && strings.Trim(n, "0123456789") == ""
}

// parseLeases читает /var/db/dhcpd_leases: какие имена назвали устройства,
// когда получали адрес. Возвращает IP -> имя.
func parseLeases(text string) map[string]string {
	res := map[string]string{}
	var name, ip string
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		switch k, v, _ := strings.Cut(line, "="); {
		case line == "{":
			name, ip = "", ""
		case line == "}":
			if _, err := netip.ParseAddr(ip); err == nil && name != "" {
				res[ip] = name
			}
		case k == "name":
			if r := []rune(v); len(r) > 64 { // имя придумало устройство
				v = string(r[:64])
			}
			name = v
		case k == "ip_address":
			ip = v
		}
	}
	return res
}
