package phone

import (
	"encoding/json"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

var dictLine = regexp.MustCompile(`(?m)^\s*("(?:[^"\\]|\\.)*"):\s*("(?:[^"\\]|\\.)*"),?\s*$`)

type pair struct{ ru, en string }

// English переводит тексты событий по словарю страницы (web/i18n-en.js), по
// тем же правилам, что и web/i18n.js: целые слова, сначала длинные куски.
// Словарь читается при первом переводе.
func English(web fs.FS) func(string) string {
	dict := sync.OnceValue(func() map[rune][]pair {
		b, _ := fs.ReadFile(web, "i18n-en.js") // без словаря текст останется русским
		res := map[rune][]pair{}
		for _, m := range dictLine.FindAllSubmatch(b, -1) {
			var p pair
			if json.Unmarshal(m[1], &p.ru) == nil && json.Unmarshal(m[2], &p.en) == nil && p.ru != "" {
				r, _ := utf8.DecodeRuneInString(p.ru)
				res[r] = append(res[r], p)
			}
		}
		for _, list := range res {
			slices.SortFunc(list, func(a, b pair) int { return len(b.ru) - len(a.ru) })
		}
		return res
	})
	return func(s string) string {
		if !strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Cyrillic, r) }) {
			return s
		}
		d := dict()
		var out strings.Builder
		prev := ' '
		for s != "" {
			r, n := utf8.DecodeRuneInString(s)
			rest := s[n:]
			text := s[:n]
			for _, p := range d[r] {
				after, ok := strings.CutPrefix(s, p.ru)
				next, _ := utf8.DecodeRuneInString(after)
				last, _ := utf8.DecodeLastRuneInString(p.ru)
				if ok && !(unicode.IsLetter(r) && unicode.IsLetter(prev)) && !(unicode.IsLetter(last) && after != "" && unicode.IsLetter(next)) {
					rest, text, r = after, p.en, last
					break
				}
			}
			out.WriteString(text)
			prev, s = r, rest
		}
		return out.String()
	}
}
