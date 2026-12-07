// Package collector собирает данные о сетевых картах и о трафике процессов.
//
// Общая часть (сетевые карты) кроссплатформенная, а сбор трафика по
// процессам вынесен в файлы под конкретную ОС: processes_darwin.go и т.д.
// Чтобы добавить Linux или Windows, достаточно реализовать функцию
// readProcessCounters в файле с нужным build-тегом.
package collector

import (
	"errors"
	"time"
)

// ErrNotSupported возвращается, если сбор трафика по процессам
// ещё не реализован для текущей ОС.
var ErrNotSupported = errors.New("сбор трафика по процессам пока не поддерживается на этой ОС")

// Interface описывает одну сетевую карту.
type Interface struct {
	Name         string   `json:"name"`
	HardwarePort string   `json:"hardwarePort"` // "Wi-Fi", "Ethernet Adapter (en4)"...
	Default      bool     `json:"default"`      // через неё идёт маршрут по умолчанию
	MAC          string   `json:"mac"`
	MTU          int      `json:"mtu"`
	Up           bool     `json:"up"`
	Loopback     bool     `json:"loopback"`
	Flags        []string `json:"flags"`
	Addrs        []string `json:"addrs"`
	BytesRecv    uint64   `json:"bytesRecv"`
	BytesSent    uint64   `json:"bytesSent"`
	PacketsRecv  uint64   `json:"packetsRecv"`
	PacketsSent  uint64   `json:"packetsSent"`
	ErrIn        uint64   `json:"errIn"`
	ErrOut       uint64   `json:"errOut"`
	// Скорости считаются по разнице с прошлым замером, в единицах в секунду.
	RxBps float64 `json:"rxBps"`
	TxBps float64 `json:"txBps"`
	RxPps float64 `json:"rxPps"`
	TxPps float64 `json:"txPps"`
}

// Process описывает процесс, который отправляет или принимает пакеты.
type Process struct {
	PID        int     `json:"pid"`
	Name       string  `json:"name"`
	App        string  `json:"app"`
	Path       string  `json:"path"`
	BytesIn    uint64  `json:"bytesIn"`
	BytesOut   uint64  `json:"bytesOut"`
	PacketsIn  uint64  `json:"packetsIn"`
	PacketsOut uint64  `json:"packetsOut"`
	RxBps      float64 `json:"rxBps"`
	TxBps      float64 `json:"txBps"`
	RxPps      float64 `json:"rxPps"`
	TxPps      float64 `json:"txPps"`
}

// Snapshot это один полный замер, который отдаётся в веб-интерфейс.
type Snapshot struct {
	Time               time.Time   `json:"time"`
	Hostname           string      `json:"hostname"`
	OS                 string      `json:"os"`
	IntervalSec        float64     `json:"intervalSec"`
	Interfaces         []Interface `json:"interfaces"`
	Processes          []Process   `json:"processes"`
	ProcessesSupported bool        `json:"processesSupported"`
	WiFiSupported      bool        `json:"wifiSupported"`
	AgentRoot          bool        `json:"agentRoot"` // агент запущен от администратора
	Network            NetworkInfo `json:"network"`
	Error              string      `json:"error,omitempty"`
}

// processCounters это сырые накопительные счётчики процесса,
// которые возвращает платформенная реализация.
type processCounters struct {
	PID        int
	Name       string
	App        string
	Path       string
	BytesIn    uint64
	BytesOut   uint64
	PacketsIn  uint64
	PacketsOut uint64
}
