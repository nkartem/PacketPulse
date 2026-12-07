package collector

// FirewallInfo описывает, как настроен фаервол компьютера.
type FirewallInfo struct {
	Supported bool   `json:"supported"`
	Root      bool   `json:"root"`
	Error     string `json:"error,omitempty"`

	// Application Firewall (Системные настройки → Сеть → Брандмауэр)
	Enabled               bool          `json:"enabled"`
	RawState              string        `json:"rawState"`
	BlockAll              bool          `json:"blockAll"`
	AllowSignedBuiltin    bool          `json:"allowSignedBuiltin"`
	AllowSignedDownloaded bool          `json:"allowSignedDownloaded"`
	Stealth               bool          `json:"stealth"`
	Logging               bool          `json:"logging"`
	Managed               bool          `json:"managed"` // настройками управляет организация (MDM)
	Apps                  []FirewallApp `json:"apps"`

	// pf: пакетный фильтр ядра
	PFEnabled bool     `json:"pfEnabled"`
	PFStatus  string   `json:"pfStatus,omitempty"`
	PFRules   []string `json:"pfRules,omitempty"`

	// Кто ждёт входящих подключений
	Listening []ListenPort `json:"listening"`
}

// FirewallApp это правило фаервола для программы.
type FirewallApp struct {
	Path    string `json:"path"`
	Allowed bool   `json:"allowed"`
	Rule    string `json:"rule"`
}

// ListenPort это порт, который слушает программа.
type ListenPort struct {
	Proto   string `json:"proto"`
	Addr    string `json:"addr"`
	Port    string `json:"port"`
	Process string `json:"process"`
	PID     string `json:"pid"`
	Service string `json:"service"`
	Exposed bool   `json:"exposed"` // доступен из сети, а не только с этого Mac
}
