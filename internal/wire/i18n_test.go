package wire

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"
)

// Страница переводит текст агента словарём web/i18n-en.js (см. web/i18n.js).
// Тест разбирает много пакетов, в том числе обрезанных на каждом байте, и
// проверяет, что в английском режиме не останется русских слов.

type dict struct {
	byFirst map[rune][][]rune
}

func loadDict(t *testing.T) *dict {
	src, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	d := &dict{byFirst: map[rune][][]rune{}}
	for _, m := range regexp.MustCompile(`(?m)^\s*("(?:[^"\\]|\\.)*"):`).FindAllStringSubmatch(string(src), -1) {
		var k string
		if json.Unmarshal([]byte(m[1]), &k) != nil || k == "" {
			continue
		}
		r := []rune(k)
		d.byFirst[r[0]] = append(d.byFirst[r[0]], r)
	}
	for _, ks := range d.byFirst {
		sort.Slice(ks, func(i, j int) bool { return len(ks[i]) > len(ks[j]) })
	}
	return d
}

// leftover возвращает то, что осталось русским после перевода.
func (d *dict) leftover(s string) string {
	rs := []rune(s)
	var out []rune
	for i := 0; i < len(rs); {
		matched := 0
		if i == 0 || !unicode.IsLetter(rs[i-1]) || !unicode.IsLetter(rs[i]) {
			for _, k := range d.byFirst[rs[i]] {
				if i+len(k) <= len(rs) && string(rs[i:i+len(k)]) == string(k) &&
					(!unicode.IsLetter(k[len(k)-1]) || i+len(k) == len(rs) || !unicode.IsLetter(rs[i+len(k)])) {
					matched = len(k)
					break
				}
			}
		}
		if matched > 0 {
			out = append(out, '#')
			i += matched
			continue
		}
		out = append(out, rs[i])
		i++
	}
	var bad []string
	for _, w := range strings.FieldsFunc(string(out), func(r rune) bool { return !unicode.IsLetter(r) }) {
		if strings.ContainsFunc(w, func(r rune) bool { return unicode.Is(unicode.Cyrillic, r) }) {
			bad = append(bad, w)
		}
	}
	return strings.Join(bad, " ")
}

func TestEnglishCoversDissector(t *testing.T) {
	d := loadDict(t)
	var samples [][]byte
	base := [][]byte{
		tcpPkt(t, 50000, 443, 100, true, false, nil),
		tcpPkt(t, 50000, 443, 101, false, true, clientHello("example.org")),
		tcpPkt(t, 50001, 80, 1, false, true, []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\nbody")),
		tcpPkt(t, 80, 50001, 1, false, true, []byte("HTTP/1.1 404 Not Found\r\nServer: x\r\n")),
		dnsPkt(t, false), dnsPkt(t, true),
		udpPkt(t, 50003, 443, []byte{0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0}),
		udpPkt(t, 50003, 443, []byte{0x43, 1, 2, 3}),
		udpPkt(t, 50002, 123, append([]byte{0x24}, make([]byte, 47)...)),
	}
	dhcp := make([]byte, 300)
	dhcp[0], dhcp[2] = 1, 6
	copy(dhcp[236:], []byte{0x63, 0x82, 0x53, 0x63, 53, 1, 1, 12, 3, 'p', 'c', '1', 50, 4, 192, 0, 2, 9, 6, 4, 192, 0, 2, 1, 51, 4, 0, 1, 0, 0, 77, 1, 0, 255})
	base = append(base, udpPkt(t, 68, 67, dhcp))
	for _, p := range base {
		for n := 0; n <= len(p); n++ {
			samples = append(samples, p[:n])
		}
	}
	seen := map[string]bool{}
	check := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		if left := d.leftover(s); left != "" {
			t.Errorf("нет перевода для %q в %q", left, s)
		}
	}
	for _, link := range []int{LinkEthernet, LinkNull, LinkRaw, LinkPktap, 999} {
		for _, p := range samples {
			r := Dissect(&Frame{No: 1, Link: link, Data: p, OrigLen: len(p) + 1}, Ctx{Stream: 1}, true, nil)
			check(r.Info)
			var walk func([]*Node)
			walk = func(ns []*Node) {
				for _, n := range ns {
					check(n.Label)
					check(n.Value)
					walk(n.Kids)
				}
			}
			walk(r.Tree)
		}
	}
	for _, f := range Fields() {
		check(f.Desc)
	}
	for _, s := range []string{"tcp.prt == 1", "tcp.port >", "(tcp", "tcp.port > abc", `x matches "(("`, "tcp ==", "tcp.port in {", "\"x", "tcp ~ \"((\"", "tcp.port in {}", "tcp )", "@"} {
		if _, err := ParseFilter(s); err != nil {
			check(err.Error())
		}
	}
	for _, e := range []error{ErrBadFile, ErrNoFrame, ErrFull, errNoLiveForTest()} {
		check(e.Error())
	}
	if t.Failed() {
		t.Log("добавьте строки в web/i18n-en.js")
	}
}
