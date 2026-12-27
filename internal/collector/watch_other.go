//go:build !darwin

package collector

// Перехват трафика устройства есть только на macOS.

type WatchDest struct {
	Addr    string `json:"addr"`
	Host    string `json:"host,omitempty"`
	Brand   string `json:"brand,omitempty"`
	Service string `json:"service,omitempty"`
	Scope   string `json:"scope"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

type WatchStatus struct {
	Supported bool        `json:"supported"`
	Active    bool        `json:"active"`
	IP        string      `json:"ip,omitempty"`
	Error     string      `json:"error,omitempty"`
	Dests     []WatchDest `json:"dests"`
}

func (c *Collector) WatchStart(ip string) WatchStatus { return unsupportedWatch() }
func (c *Collector) WatchStop(ip string) WatchStatus  { return unsupportedWatch() }
func (c *Collector) WatchStatusFor(ip string) WatchStatus {
	return unsupportedWatch()
}

func unsupportedWatch() WatchStatus {
	return WatchStatus{Supported: false, Error: "перехват трафика устройства доступен только на macOS", Dests: []WatchDest{}}
}

// CloseWatch: перехвата здесь нет, останавливать нечего.
func CloseWatch() {}
