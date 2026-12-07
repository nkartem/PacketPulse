package collector

import "time"

// Field это одно поле заголовка пакета: "TTL" -> "64".
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Hint  string `json:"hint,omitempty"`
}

// Layer это один уровень пакета (Ethernet, IPv4, TCP, TLS...).
type Layer struct {
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
}

// PacketInfo это один перехваченный пакет.
type PacketInfo struct {
	ID         uint64    `json:"id"`
	Time       time.Time `json:"time"`
	Dir        string    `json:"dir"` // in или out
	Interface  string    `json:"interface"`
	Length     int       `json:"length"` // размер на проводе
	Proto      string    `json:"proto"`
	Src        string    `json:"src"`
	Dst        string    `json:"dst"`
	Flags      []string  `json:"flags,omitempty"`
	PayloadLen int       `json:"payloadLen"`
	Summary    string    `json:"summary"` // что это за пакет, по-русски
	Layers     []Layer   `json:"layers"`
	Hex        string    `json:"hex"` // первые байты пакета
}

// PacketsResult это ответ /api/packets.
type PacketsResult struct {
	Supported  bool         `json:"supported"`
	Enabled    bool         `json:"enabled"` // идёт ли захват
	Error      string       `json:"error,omitempty"`
	Interfaces []string     `json:"interfaces"`
	Since      time.Time    `json:"since"`
	Packets    []PacketInfo `json:"packets"`
	// Сколько пакетов этого соединения увидели с начала захвата.
	SeenIn  uint64 `json:"seenIn"`
	SeenOut uint64 `json:"seenOut"`
}

// PacketQuery описывает соединение, пакеты которого нужны.
type PacketQuery struct {
	Proto      string // tcp4, udp6...
	LocalAddr  string
	LocalPort  string
	RemoteAddr string
	RemotePort string
	Dir        string // in, out или пусто для обоих
}
