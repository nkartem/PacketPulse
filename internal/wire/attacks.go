package wire

import (
	"bytes"
	"context"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Признаки атак в запросах HTTP без шифрования: SQL-инъекции, выход из папки
// сайта, запуск команд и подобное. Агент только читает чужие запросы и сам
// ничего такого не отправляет. Совпадение не значит, что атака удалась.

const (
	MaxAttacks    = 2000
	maxAttackBody = 64 << 10
	maxAttackText = 8 << 10
)

// AttackSign это признак в одном запросе.
type AttackSign struct {
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Where  string `json:"where"`            // address, body, header
	Name   string `json:"name,omitempty"`   // параметр или заголовок
	Sample string `json:"sample,omitempty"` // что именно совпало
}

// Attack это запрос с признаком.
type Attack struct {
	AttackSign
	No     int    `json:"no"`
	Stream int32  `json:"stream"`
	Client string `json:"client"`
	Server string `json:"server"`
	Method string `json:"method"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	Status int    `json:"status,omitempty"` // что ответил сервер, 0: ответа не видно
	Proc   string `json:"proc,omitempty"`
}

// Attacks это ответ /api/wire/attacks.
type Attacks struct {
	Items    []Attack `json:"items"`
	Requests int      `json:"requests"` // сколько запросов посмотрели
	More     bool     `json:"more,omitempty"`
	Pending  bool     `json:"pending,omitempty"`
}

var attackTitles = map[string]string{
	"sql":   "Похоже на SQL-инъекцию",
	"path":  "Попытка выйти из папки сайта",
	"cmd":   "Попытка запустить команду",
	"xss":   "Попытка внедрить скрипт",
	"log4j": "Похоже на атаку Log4Shell",
	"shell": "Похоже на атаку Shellshock",
	"php":   "Попытка выполнить код PHP",
}

// attackRules по порядку: в одном месте засчитывается первое совпадение.
var attackRules = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"log4j", regexp.MustCompile(`\$\{\s*(jndi\s*:|(lower|upper|env|sys|::-)[^}]{0,20}\}?[^}]{0,40}\$\{|(lower|upper):j\})`)},
	{"shell", regexp.MustCompile(`\(\)\s*\{\s*:?\s*;?\s*\}\s*;`)},
	{"php", regexp.MustCompile(`php://(input|filter)|<\?php\s|\ballow_url_include\s*=`)},
	{"path", regexp.MustCompile(`(\.\.[/\\]){2,}|\.\.[/\\](etc|windows|proc)[/\\]|/etc/(passwd|shadow)\b|\bwindows[/\\]win\.ini\b|/proc/self/environ\b`)},
	{"sql", regexp.MustCompile(`\bunion\s+(all\s+|distinct\s+)?select\b` +
		`|['")]\s*(or|and|\|\|)\s+\(*\s*['"]?\d+['"]?\s*(=|like|<|>)\s*['"]?\d+` +
		`|['"]\s*(or|and|\|\|)\s+\(*\s*['"][^'"]{0,20}['"]\s*(=|like)\s*['"]` +
		`|^\s*-?\d+\s*\)*\s+(or|and)\s+\(*\s*\d+\s*=\s*\d+` +
		`|\b(pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(` +
		`|\bxp_cmdshell\b|\bwaitfor\s+delay\s+['"]` +
		`|\b(and|or|select|if)\b[^&]{0,40}\bsleep\s*\(\s*\d` +
		`|['");]\s*;?\s*(drop|alter|truncate)\s+table\s+\w` +
		`|\bfrom\s+information_schema\.` +
		`|\border\s+by\s+\d+\s*(--|#)|['"]\s*(--|#)\s*-?\s*$`)},
	{"cmd", regexp.MustCompile("([;|`]|&&|\\$\\()\\s*((cat|wget|curl|nc|ncat|ping|chmod|rm|ls|python3?|perl)\\s+(-\\w|/|https?:|\\$|\\d)|(ba|z)?sh\\s+(-|/)|/bin/\\w+|(id|whoami|uname|ls)(\\s+-\\w+)?\\s*($|[;|&)`]))")},
	{"xss", regexp.MustCompile(`<script[\s>/]|<\w+[^>]{0,200}[\s/]on(error|load|click|mouseover|focus|toggle)\s*=|(^|['"=])\s*javascript:\s*[\w.]+\s*\(`)},
}

var reSQLComment = regexp.MustCompile(`/\*[^*]{0,100}\*/`)

// decodeAttack снимает маскировку: двойное кодирование %, плюсы вместо
// пробелов, вставленные комментарии и разный регистр.
func decodeAttack(s string, plus bool) string {
	s = s[:min(len(s), maxAttackText)]
	for range 3 {
		d := s
		if plus {
			d = strings.ReplaceAll(d, "+", " ")
		}
		d = unescape(d)
		if d == s {
			break
		}
		s = d
	}
	return strings.ToLower(reSQLComment.ReplaceAllString(s, " "))
}

// unescape раскрывает %XX и пропускает испорченные: url.QueryUnescape на них
// отказался бы от всей строки.
func unescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	hex := func(c byte) int {
		return strings.IndexByte("0123456789abcdef", c|0x20)
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if h, l := hex(s[i+1]), hex(s[i+2]); h >= 0 && l >= 0 {
				b = append(b, byte(h<<4|l))
				i += 2
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

func matchAttack(text string, only ...string) (kind, sample string) {
	for _, r := range attackRules {
		if len(only) > 0 && !slices.Contains(only, r.kind) {
			continue
		}
		if m := r.re.FindStringIndex(text); m != nil {
			return r.kind, attackSample(text[m[0]:min(m[1]+20, len(text))])
		}
	}
	return "", ""
}

func attackSample(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80]) + "…"
	}
	return s
}

func requestSigns(m *httpMsg) []AttackSign {
	var res []AttackSign
	seen := map[string]bool{}
	add := func(where, name, text string, only ...string) {
		kind, sample := matchAttack(text, only...)
		if kind == "" || seen[kind] {
			return
		}
		seen[kind] = true
		res = append(res, AttackSign{kind, attackTitles[kind], where, attackSample(name), sample})
	}
	// Параметры проверяем по одному: иначе «&id=» сошло бы за команду.
	params := func(where, q string) {
		for i := 0; q != "" && i < 200; i++ {
			var p string
			p, q, _ = strings.Cut(q, "&")
			k, v, _ := strings.Cut(p, "=")
			add(where, unescape(k), decodeAttack(v, true))
			add(where, "", decodeAttack(k, true))
		}
	}
	path, query, _ := strings.Cut(m.uri, "?")
	add("address", "", decodeAttack(path, false))
	params("address", query)
	for _, h := range []string{"user-agent", "referer", "cookie", "x-forwarded-for", "x-api-version", "authorization", "accept-language"} {
		// В заголовках ищем только то, что иначе там не встречается.
		add("header", h, decodeAttack(m.head[h], false), "log4j", "shell")
	}
	body := m.body[:min(len(m.body), maxAttackBody)]
	typ, _, _ := mime.ParseMediaType(m.head["content-type"])
	switch {
	case typ == "application/x-www-form-urlencoded":
		params("body", string(body))
	case strings.HasPrefix(typ, "text/") || strings.HasSuffix(typ, "json") || strings.HasSuffix(typ, "xml"):
		// Кавычки и теги для таких данных обычны, поэтому только надёжные признаки.
		add("body", "", decodeAttack(strings.ReplaceAll(string(body), `\"`, `"`), false), "log4j", "php", "path")
	}
	return res
}

// RequestSigns ищет признаки в начале одного запроса: в пакете захвата.
// path приходит без параметров, в них бывают личные данные.
func RequestSigns(payload []byte) (signs []AttackSign, host, path string) {
	if !looksHTTP(payload) || bytes.HasPrefix(payload, []byte("HTTP/")) {
		return nil, "", ""
	}
	m, n := parseHead(payload)
	if n == 0 || m.method == "" {
		return nil, "", ""
	}
	m.body = payload[n:]
	path, _, _ = strings.Cut(m.uri, "?")
	return requestSigns(&m), attackSample(m.head["host"]), attackSample(path)
}

// Attacks проверяет все запросы HTTP в соединениях, у которых хоть один пакет
// подходит под фильтр отображения.
func (s *Session) Attacks(ctx context.Context, expr string) (Attacks, error) {
	res := Attacks{Items: []Attack{}}
	if err := s.lockObjects(ctx); err != nil {
		return res, err
	}
	defer s.unlockObjects()
	picked := map[int32]bool{}
	if expr != "" {
		frames, err := s.Export(expr)
		if err != nil {
			return res, err
		}
		for _, fr := range frames {
			picked[fr.stream] = picked[fr.stream] || fr.net.L4 == 6
		}
	}
	frames, _, _ := s.snapshot()
	streams, http := map[int32][]*Frame{}, map[int32]bool{}
	for _, fr := range frames {
		if fr.net.L4 != 6 || expr != "" && !picked[fr.stream] {
			continue
		}
		streams[fr.stream] = append(streams[fr.stream], fr)
		http[fr.stream] = http[fr.stream] || strings.Contains(fr.path, "http")
	}
scan:
	for st, list := range streams {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if !http[st] {
			continue
		}
		for _, c := range connections(list) {
			req, resp := c.sides()
			asks := parseHTTP(req, nil)
			res.Requests += len(asks)
			// Ответы разбираем ради кода: по нему видно, что ответил сервер.
			whole := len(req.runs) <= 1
			var paired []*httpMsg
			answers := parseHTTP(resp, func(no int) *httpMsg {
				q := pairRequest(asks, no, whole)
				paired = append(paired, q)
				return q
			})
			for i := range answers {
				if i < len(paired) && paired[i] != nil {
					paired[i].status = answers[i].status
				}
			}
			for i := range asks {
				m := &asks[i]
				path, _, _ := strings.Cut(m.uri, "?")
				if u, err := url.PathUnescape(path); err == nil {
					path = u
				}
				for _, sign := range requestSigns(m) {
					if len(res.Items) >= MaxAttacks {
						res.More = true
						break scan
					}
					a := Attack{AttackSign: sign, No: m.no, Stream: st, Client: resp.dst, Server: req.dst,
						Method: attackSample(m.method), Host: attackSample(m.head["host"]), Path: attackSample(path), Status: m.status}
					if m.no > 0 && m.no <= len(frames) {
						a.Proc = frames[m.no-1].row.Proc
					}
					res.Items = append(res.Items, a)
				}
			}
		}
	}
	slices.SortStableFunc(res.Items, func(a, b Attack) int { return a.No - b.No })
	_, _, res.Pending, _ = s.Matched(expr)
	return res, nil
}
