// Package wire это анализатор пакетов в духе Wireshark: разбор протоколов
// в дерево полей, фильтры отображения, потоки, статистика, файлы
// .pcap/.pcapng. Пакет не зависит от libpcap и работает на любой ОС; живой
// захват есть только там, где есть live_*.go.
//
// Разбор написан с расчётом на чужие и испорченные данные: каждое чтение
// проверяет границы, у каждого цикла есть предел, а паника в разборщике
// превращается в пометку «пакет повреждён», а не в падение агента.
package wire

import (
	"net/netip"
	"strconv"
	"strings"
)

// Node это строка дерева разбора. Off и Len указывают на байты кадра, чтобы
// страница подсветила их в hex.
type Node struct {
	Label string  `json:"t"`
	Value string  `json:"v,omitempty"`
	Field string  `json:"f,omitempty"` // имя поля для фильтра, например tcp.port
	Raw   string  `json:"r,omitempty"` // значение для фильтра «поле == значение»
	Off   int     `json:"o"`
	Len   int     `json:"l"`
	Warn  bool    `json:"w,omitempty"` // ошибка разбора
	Kids  []*Node `json:"k,omitempty"`
}

// val это значение поля для фильтров.
type val struct {
	s   string
	n   uint64
	isN bool
	ip  netip.Addr
}

func numVal(n uint64) val           { return val{s: strconv.FormatUint(n, 10), n: n, isN: true} }
func strVal(s string) val           { return val{s: s} }
func ipVal(a netip.Addr) val        { return val{s: a.String(), ip: a} }
func boolVal(b bool) val            { return numVal(map[bool]uint64{false: 0, true: 1}[b]) }
func (v val) String() string        { return v.s }
func hex16(n uint16) string         { return "0x" + leftPad(strconv.FormatUint(uint64(n), 16), 4) }
func hex8(n uint8) string           { return "0x" + leftPad(strconv.FormatUint(uint64(n), 16), 2) }
func hex32(n uint32) string         { return "0x" + leftPad(strconv.FormatUint(uint64(n), 16), 8) }
func itoa(n int) string             { return strconv.Itoa(n) }
func utoa(n uint64) string          { return strconv.FormatUint(n, 10) }
func plural(n int, s string) string { return itoa(n) + " " + s }

func leftPad(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return strings.Repeat("0", n-len(s)) + s
}

func macString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*3)
	for i, c := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// printable делает строку из чужих байтов безопасной для показа: без
// управляющих символов и не длиннее max.
func printable(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	var sb strings.Builder
	for _, r := range string(b) {
		switch {
		case r == '\uFFFD' || r < 0x20 || r == 0x7f:
			sb.WriteByte('.')
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// quoteFilter оформляет значение для строки фильтра.
func quoteFilter(s string) string {
	if s == "" {
		return `""`
	}
	plain := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".:/_-", r)) {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	return strconv.Quote(s)
}
