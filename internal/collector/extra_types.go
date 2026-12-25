package collector

import "time"

// NetworkInfo описывает, через что компьютер выходит в сеть.
type NetworkInfo struct {
	DefaultInterface string `json:"defaultInterface"`
	DefaultPort      string `json:"defaultPort"` // "Wi-Fi", "Ethernet Adapter (en4)" и т.п.
	Gateway          string `json:"gateway"`
}

// WiFiNetwork это соседняя сеть Wi-Fi, которую видит адаптер.
type WiFiNetwork struct {
	SSID     string `json:"ssid"`
	BSSID    string `json:"bssid,omitempty"`
	Channel  string `json:"channel"`
	Band     string `json:"band"`
	Width    string `json:"width"`
	PHYMode  string `json:"phyMode"`
	Security string `json:"security"`
	RSSI     *int   `json:"rssi,omitempty"`
	Noise    *int   `json:"noise,omitempty"`

	ie []byte // что точка сообщает о себе, только у сети с именем текущей
}

// WiFiInfo это всё, что удаётся узнать об адаптере Wi-Fi и текущей сети.
type WiFiInfo struct {
	Supported bool      `json:"supported"`
	UpdatedAt time.Time `json:"updatedAt"`
	Error     string    `json:"error,omitempty"`

	// Адаптер
	Interface         string   `json:"interface"`
	HardwareMAC       string   `json:"hardwareMac"`
	CurrentMAC        string   `json:"currentMac"`
	PowerOn           bool     `json:"powerOn"`
	Status            string   `json:"status"`
	CardType          string   `json:"cardType"`
	Vendor            string   `json:"vendor"`
	Firmware          string   `json:"firmware"`
	SupportedPHYModes string   `json:"supportedPhyModes"`
	SupportedChannels []string `json:"supportedChannels"`
	Capabilities      []string `json:"capabilities"`
	CountryCode       string   `json:"countryCode"`
	Locale            string   `json:"locale"`
	CoreWLANVersion   string   `json:"coreWlanVersion"`

	// Текущая сеть
	Connected  bool    `json:"connected"`
	SSID       string  `json:"ssid"`
	BSSID      string  `json:"bssid"`
	Redacted   bool    `json:"redacted"` // macOS скрыла SSID/BSSID
	Helper     string  `json:"helper"`   // помощник Wi-Fi: running, denied, notDetermined или "" (не запущен)
	Channel    string  `json:"channel"`
	Band       string  `json:"band"`
	Width      string  `json:"width"`
	PHYMode    string  `json:"phyMode"`
	Security   string  `json:"security"`
	RSSI       *int    `json:"rssi,omitempty"`
	Noise      *int    `json:"noise,omitempty"`
	SNR        *int    `json:"snr,omitempty"`
	Quality    *int    `json:"quality,omitempty"` // 0..100
	TxRateMbps int     `json:"txRateMbps"`
	MCS        *int    `json:"mcs,omitempty"`
	NetCountry string  `json:"netCountry"`
	RxBps      float64 `json:"rxBps"`
	TxBps      float64 `json:"txBps"`

	// IP-настройки
	ConfigMethod string   `json:"configMethod"`
	IPv4         []string `json:"ipv4"`
	IPv6         []string `json:"ipv6"`
	SubnetMask   string   `json:"subnetMask"`
	Router       string   `json:"router"`
	DNS          []string `json:"dns"`
	DHCPServer   string   `json:"dhcpServer"`
	LeaseStart   string   `json:"leaseStart"`
	LeaseEnd     string   `json:"leaseEnd"`

	Nearby []WiFiNetwork `json:"nearby"`
	Check  *WiFiCheck    `json:"check,omitempty"` // оценка сети, см. wificheck.go
}

// Connection это одно сетевое соединение процесса.
type Connection struct {
	PID        int     `json:"pid"`
	Process    string  `json:"process"`
	App        string  `json:"app,omitempty"`
	Proto      string  `json:"proto"`
	LocalAddr  string  `json:"localAddr"`
	LocalPort  string  `json:"localPort"`
	RemoteAddr string  `json:"remoteAddr"`
	RemotePort string  `json:"remotePort"`
	RemoteHost string  `json:"remoteHost"`      // обратный DNS, если удалось
	Site       string  `json:"site"`            // настоящее имя сайта, если видели (sudo)
	SiteSource string  `json:"siteSource"`      // sni: из этого соединения, dns: по адресу
	Brand      string  `json:"brand,omitempty"` // известный сервис: YouTube, Steam
	BrandBy    string  `json:"brandBy,omitempty"`
	Scope      string  `json:"scope"` // internet, lan, local, multicast, any
	Service    string  `json:"service"`
	Interface  string  `json:"interface"`
	State      string  `json:"state"`
	BytesIn    uint64  `json:"bytesIn"`
	BytesOut   uint64  `json:"bytesOut"`
	PacketsIn  uint64  `json:"packetsIn"`
	PacketsOut uint64  `json:"packetsOut"`
	RxBps      float64 `json:"rxBps"`
	TxBps      float64 `json:"txBps"`
	RTTms      float64 `json:"rttMs"`

	path string // файл программы, как его назвала ps
}
