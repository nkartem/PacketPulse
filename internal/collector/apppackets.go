package collector

import "time"

// appPacketsMax: столько последних пакетов программы отдаём странице.
const appPacketsMax = 1000

// AppConn это одно соединение программы, пакеты которого перехвачены.
type AppConn struct {
	Proto      string `json:"proto"` // tcp или udp
	LocalPort  string `json:"localPort"`
	RemoteAddr string `json:"remoteAddr"`
	RemotePort string `json:"remotePort"`
	Service    string `json:"service,omitempty"`
	Scope      string `json:"scope"`
	Site       string `json:"site,omitempty"`
	Host       string `json:"host,omitempty"` // обратный DNS, если имя сайта неизвестно
	Brand      string `json:"brand,omitempty"`
	BrandBy    string `json:"brandBy,omitempty"`
	SeenIn     uint64 `json:"seenIn"`
	SeenOut    uint64 `json:"seenOut"`
}

// AppPacket это один пакет программы. Conn: номер соединения в ответе.
type AppPacket struct {
	Time    time.Time `json:"time"`
	Dir     string    `json:"dir"` // in или out
	Conn    int       `json:"conn"`
	Size    int       `json:"size"`
	Data    int       `json:"data"` // байт без заголовков
	Flags   []string  `json:"flags,omitempty"`
	Summary string    `json:"summary"`
}

// AppPacketsResult это ответ /api/app/packets.
type AppPacketsResult struct {
	Supported bool        `json:"supported"`
	Enabled   bool        `json:"enabled"` // идёт ли захват
	Error     string      `json:"error,omitempty"`
	Since     time.Time   `json:"since"`
	Conns     []AppConn   `json:"conns"`
	Packets   []AppPacket `json:"packets"` // новые первыми
	InMemory  int         `json:"inMemory"`
	Unknown   int         `json:"unknown"` // пакеты, у которых программа не определена
}
