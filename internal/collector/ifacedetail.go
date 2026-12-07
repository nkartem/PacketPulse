package collector

import "strings"

// IfaceDetail это подробности об одной сетевой карте для окна в интерфейсе.
type IfaceDetail struct {
	Supported bool   `json:"supported"`
	Name      string `json:"name"`
	Error     string `json:"error,omitempty"`

	Title       string `json:"title"`       // "Wi-Fi адаптер", "Туннель (utun)"...
	Kind        string `json:"kind"`        // physical, virtual, tunnel, loopback
	Description string `json:"description"` // что это и зачем
	CreatedBy   string `json:"createdBy"`   // кто создаёт
	Guess       bool   `json:"guess"`       // описание основано на предположении

	HardwarePort string   `json:"hardwarePort"`
	Type         string   `json:"type"` // из ifconfig -v: Wi-Fi, USB Ethernet...
	Status       string   `json:"status"`
	Flags        string   `json:"flags"`
	Options      string   `json:"options"`
	MAC          string   `json:"mac"`
	MTU          string   `json:"mtu"`
	Media        string   `json:"media"`
	LinkQuality  string   `json:"linkQuality"`
	Uplink       string   `json:"uplink"`
	Downlink     string   `json:"downlink"`
	Scheduler    string   `json:"scheduler"`
	Generation   string   `json:"generation"`
	Members      []string `json:"members"`
	Parent       string   `json:"parent"`
	Agents       []string `json:"agents"` // сетевые агенты macOS, которые привязаны к карте
	Addrs        []string `json:"addrs"`

	Owners []IfaceOwner `json:"owners"` // процесс, который создал (для utun)
	Users  []IfaceUser  `json:"users"`  // программы, у которых сейчас есть соединения через карту
}

// IfaceOwner это процесс, который держит управляющий сокет туннеля.
type IfaceOwner struct {
	Process string `json:"process"`
	PID     string `json:"pid"`
}

// IfaceUser это программа, которая сейчас передаёт данные через карту.
type IfaceUser struct {
	Process  string `json:"process"`
	PID      int    `json:"pid"`
	Conns    int    `json:"conns"`
	BytesIn  uint64 `json:"bytesIn"`
	BytesOut uint64 `json:"bytesOut"`
}

type ifaceKnown struct {
	title, kind, desc, by string
	guess                 bool
}

// describeIface объясняет по имени и типу, что это за карта.
func describeIface(name, port, typ string, agents []string) ifaceKnown {
	agentText := strings.ToLower(strings.Join(agents, " "))
	switch {
	case name == "lo0":
		return ifaceKnown{"Loopback (петля)", "loopback",
			"Виртуальная карта для связи программ внутри этого Mac (адрес 127.0.0.1). Пакеты никуда не уходят из компьютера. Через неё, например, браузер открывает PacketPulse на localhost.",
			"ядро macOS, есть всегда", false}
	case strings.HasPrefix(name, "gif"):
		return ifaceKnown{"Туннель GIF", "tunnel",
			"Generic tunnel interface: заворачивает IPv4 в IPv6 или наоборот. Создаётся при загрузке и почти никогда не используется.",
			"ядро macOS при загрузке", false}
	case strings.HasPrefix(name, "stf"):
		return ifaceKnown{"Туннель 6to4", "tunnel",
			"Старый механизм 6to4 для доступа к IPv6 через IPv4. Создаётся при загрузке, обычно не используется.",
			"ядро macOS при загрузке", false}
	case strings.HasPrefix(name, "awdl"):
		return ifaceKnown{"Apple Wireless Direct Link", "virtual",
			"Прямая Wi-Fi-связь между устройствами Apple без роутера. Нужна для AirDrop, AirPlay, Sidecar, Universal Control и Continuity Camera. Работает поверх того же Wi-Fi-чипа, что и en0.",
			"macOS (служба airportd)", false}
	case strings.HasPrefix(name, "llw"):
		return ifaceKnown{"Low Latency WLAN", "virtual",
			"Канал с низкой задержкой в паре с awdl0. Используется для Continuity, Sidecar и Universal Control, где важна быстрая реакция.",
			"macOS (служба airportd)", false}
	case strings.HasPrefix(name, "nan"):
		return ifaceKnown{"Wi-Fi Aware (NAN)", "virtual",
			"Neighbor Awareness Networking: устройства находят друг друга и соединяются напрямую по Wi-Fi без точки доступа. Работает поверх Wi-Fi-чипа.",
			"macOS (служба airportd)", false}
	case strings.HasPrefix(name, "ap") && typ == "Wi-Fi":
		return ifaceKnown{"Wi-Fi точка доступа", "virtual",
			"Виртуальный интерфейс, через который Mac сам раздаёт Wi-Fi: «Общий доступ к интернету» по Wi-Fi или режим точки доступа. Пока раздача выключена, он неактивен.",
			"macOS (служба airportd)", false}
	case strings.HasPrefix(name, "utun"):
		k := ifaceKnown{"Туннель utun", "tunnel",
			"Виртуальный туннель, который создаёт программа. Пакеты в него уходят не в сеть, а в эту программу, а она уже решает, что с ними делать (шифрует и отправляет на VPN-сервер и т.п.). Такие туннели делают VPN-клиенты, iCloud Private Relay и сама macOS для связи между вашими устройствами Apple.",
			"программа через com.apple.net.utun_control", false}
		switch {
		case strings.Contains(agentText, "rapport"):
			k.desc = "Туннель службы Rapport (Continuity): через него Mac связывается с вашими iPhone, iPad и Apple Watch для Handoff, общего буфера обмена, разблокировки с Apple Watch и Universal Control. " + k.desc
		case strings.Contains(agentText, "vpn") || strings.Contains(agentText, "networkextension"):
			k.desc = "Туннель VPN. " + k.desc
		}
		return k
	case strings.HasPrefix(name, "ipsec"):
		return ifaceKnown{"Туннель IPsec", "tunnel", "Встроенный в macOS VPN по протоколу IPsec/IKEv2.", "macOS (VPN из Системных настроек)", false}
	case strings.HasPrefix(name, "ppp"):
		return ifaceKnown{"Туннель PPP", "tunnel", "PPP-соединение: модем или VPN L2TP/PPTP.", "macOS (pppd)", false}
	case strings.HasPrefix(name, "bridge"):
		if port == "Thunderbolt Bridge" {
			return ifaceKnown{"Thunderbolt Bridge (мост)", "virtual",
				"Виртуальный мост, который объединяет порты Thunderbolt (en1, en2, en3). Если соединить два Mac кабелем Thunderbolt, между ними появится сеть через этот мост.",
				"macOS", false}
		}
		return ifaceKnown{"Сетевой мост", "virtual",
			"Виртуальный мост. Мосты bridge100 и выше обычно создают «Общий доступ к интернету» или программы виртуализации (Docker, UTM, Parallels, VMware), чтобы соединить виртуальные машины с сетью.",
			"macOS или программа виртуализации", true}
	case strings.HasPrefix(name, "vmenet") || strings.HasPrefix(name, "vmnet"):
		return ifaceKnown{"Карта виртуальной машины", "virtual", "Сетевая карта виртуальной машины (Virtualization.framework, Docker, UTM, Parallels, VMware).", "программа виртуализации", false}
	case strings.HasPrefix(name, "feth"):
		return ifaceKnown{"Fake Ethernet", "virtual", "Пара виртуальных Ethernet-карт, соединённых друг с другом. Используют программы виртуализации и некоторые VPN.", "программа", true}
	case strings.HasPrefix(name, "anpi"):
		return ifaceKnown{"Служебная карта Apple (anpi)", "virtual",
			"Apple Network Private Interface: служебный интерфейс Mac на Apple Silicon, связанный с портами USB-C/Thunderbolt. Работает в паре с картами «Ethernet Adapter» (en4–en6) и активируется, когда по USB-C подключено устройство Apple, умеющее сеть.",
			"macOS", true}
	case strings.HasPrefix(name, "pktap") || strings.HasPrefix(name, "XHC"):
		return ifaceKnown{"Интерфейс захвата", "virtual", "Служебный интерфейс для захвата пакетов (pktap) или USB-трафика (XHC).", "macOS", false}
	}

	switch {
	case port == "Wi-Fi" || (typ == "Wi-Fi" && strings.HasPrefix(name, "en")):
		return ifaceKnown{"Wi-Fi адаптер", "physical",
			"Настоящий беспроводной адаптер. Через него Mac подключается к Wi-Fi-сети и чаще всего выходит в интернет.",
			"драйвер Wi-Fi macOS (железо)", false}
	case strings.HasPrefix(port, "Thunderbolt") || typ == "IP over Thunderbolt":
		return ifaceKnown{"Порт Thunderbolt", "physical",
			"Физический порт Thunderbolt/USB-C, который умеет передавать сеть (IP over Thunderbolt). Входит в Thunderbolt Bridge.",
			"драйвер Thunderbolt macOS (железо)", false}
	case strings.HasPrefix(port, "Ethernet Adapter"):
		return ifaceKnown{"Ethernet Adapter (служебный)", "virtual",
			"Сетевая карта, которую macOS на Apple Silicon создаёт для портов USB-C в паре с anpi-интерфейсами. Она активна, только когда по USB-C подключено устройство Apple, умеющее сеть. Это не обычный Ethernet-разъём.",
			"macOS", true}
	case strings.Contains(strings.ToLower(port), "iphone") || strings.Contains(strings.ToLower(port), "ipad"):
		return ifaceKnown{"Режим модема iPhone/iPad", "physical", "Интернет через подключённый по USB iPhone или iPad.", "macOS", false}
	case strings.Contains(port, "Ethernet") || strings.Contains(port, "LAN") || typ == "Ethernet" || typ == "USB Ethernet":
		return ifaceKnown{"Ethernet-адаптер", "physical", "Проводная сетевая карта: встроенная или USB/Thunderbolt-адаптер.", "драйвер macOS (железо)", false}
	}
	return ifaceKnown{"Сетевая карта", "virtual", "Про эту карту нет готового описания. Смотрите тип, агентов и программы, которые через неё работают.", "неизвестно", true}
}
