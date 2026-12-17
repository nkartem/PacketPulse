package wire

// LiveOptions — настройки живого захвата.
type LiveOptions struct {
	Ifaces  []string `json:"ifaces"`
	Filter  string   `json:"filter"`
	Promisc bool     `json:"promisc"`
	Snaplen int      `json:"snaplen"`
	Pktap   bool     `json:"pktap"` // macOS: подписать каждый пакет программой
}

// Iface — сетевая карта, которую можно слушать.
type Iface struct {
	Name     string   `json:"name"`
	Desc     string   `json:"desc,omitempty"`
	Addrs    []string `json:"addrs"`
	Up       bool     `json:"up"`
	Loopback bool     `json:"loopback"`
}

// NormalizeLink переводит DLT живого захвата в LINKTYPE файлов.
func NormalizeLink(dlt int) int {
	switch dlt {
	case 12, 14:
		return LinkRaw
	case 149: // DLT_PKTAP на macOS
		return LinkPktap
	}
	return dlt
}
