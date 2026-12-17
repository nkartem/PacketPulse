package wire

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Фильтр отображения в синтаксисе Wireshark:
//
//	ip.addr == 192.168.1.10 && tcp.port == 443
//	dns || arp
//	!(tcp.flags.syn == 1) and frame.len > 100
//	http.host contains "example"   tls.handshake.extensions_server_name matches "(?i)google"
//	tcp.port in {80 443 8080}      ip.src == 10.0.0.0/8
//
// «!=» означает «ни одно значение не равно», как в Wireshark 4.

const (
	maxFilterLen    = 2000
	maxFilterTokens = 400
	maxFilterDepth  = 50
	maxRegexpLen    = 256
)

type Filter struct {
	text string
	root fnode
	want map[string]bool
}

// Want: поля, которые фильтру нужно получить от разборщика.
func (f *Filter) Want() map[string]bool { return f.want }

// FilterError — ошибка в тексте фильтра, Pos — где (в символах).
type FilterError struct {
	Msg string `json:"error"`
	Pos int    `json:"pos"`
}

func (e *FilterError) Error() string { return e.Msg }

// ParseFilter разбирает фильтр. Пустая строка — нет фильтра (nil, nil).
func ParseFilter(s string) (*Filter, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if len(s) > maxFilterLen {
		return nil, &FilterError{Msg: fmt.Sprintf("фильтр длиннее %d символов", maxFilterLen)}
	}
	toks, err := lex(s)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks, want: map[string]bool{}}
	root, err := p.or()
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != tEOF {
		return nil, &FilterError{Msg: "лишнее в конце фильтра: «" + t.text + "»", Pos: t.pos}
	}
	return &Filter{text: s, root: root, want: p.want}, nil
}

// Match проверяет кадр по результату разбора (с полями из Want).
func (f *Filter) Match(fr *Frame, r *Result) bool {
	if f == nil {
		return true
	}
	return f.root.eval(&evalCtx{fr: fr, r: r})
}

// ---------- лексер ----------

type tkind int

const (
	tEOF tkind = iota
	tWord
	tString
	tCmp // == != > < >= <=
	tAnd
	tOr
	tNot
	tLParen
	tRParen
	tLBrace
	tRBrace
	tComma
	tContains
	tMatches
	tIn
)

type token struct {
	kind tkind
	text string
	pos  int
}

var wordOps = map[string]token{
	"and": {kind: tAnd}, "or": {kind: tOr}, "not": {kind: tNot}, "contains": {kind: tContains}, "matches": {kind: tMatches}, "in": {kind: tIn},
	"eq": {kind: tCmp, text: "=="}, "ne": {kind: tCmp, text: "!="}, "gt": {kind: tCmp, text: ">"}, "lt": {kind: tCmp, text: "<"},
	"ge": {kind: tCmp, text: ">="}, "le": {kind: tCmp, text: "<="}, "~": {kind: tMatches},
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._-:/", r)
}

func lex(s string) ([]token, error) {
	var out []token
	rs := []rune(s)
	for i := 0; i < len(rs); {
		if len(out) > maxFilterTokens {
			return nil, &FilterError{Msg: "слишком сложный фильтр", Pos: i}
		}
		r := rs[i]
		two := ""
		if i+1 < len(rs) {
			two = string(rs[i : i+2])
		}
		switch {
		case unicode.IsSpace(r):
			i++
		case two == "==" || two == "!=" || two == ">=" || two == "<=":
			out = append(out, token{tCmp, two, i})
			i += 2
		case two == "&&":
			out = append(out, token{tAnd, two, i})
			i += 2
		case two == "||":
			out = append(out, token{tOr, two, i})
			i += 2
		case r == '=':
			out = append(out, token{tCmp, "==", i})
			i++
		case r == '>' || r == '<':
			out = append(out, token{tCmp, string(r), i})
			i++
		case r == '!':
			out = append(out, token{tNot, "!", i})
			i++
		case r == '~':
			out = append(out, token{tMatches, "~", i})
			i++
		case r == '(':
			out = append(out, token{tLParen, "(", i})
			i++
		case r == ')':
			out = append(out, token{tRParen, ")", i})
			i++
		case r == '{':
			out = append(out, token{tLBrace, "{", i})
			i++
		case r == '}':
			out = append(out, token{tRBrace, "}", i})
			i++
		case r == ',':
			out = append(out, token{tComma, ",", i})
			i++
		case r == '"':
			j := i + 1
			for j < len(rs) && rs[j] != '"' {
				if rs[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(rs) {
				return nil, &FilterError{Msg: "нет закрывающей кавычки", Pos: i}
			}
			v, err := strconv.Unquote(string(rs[i : j+1]))
			if err != nil {
				return nil, &FilterError{Msg: "неверная строка в кавычках", Pos: i}
			}
			out = append(out, token{tString, v, i})
			i = j + 1
		case isWordRune(r):
			j := i
			for j < len(rs) && isWordRune(rs[j]) {
				j++
			}
			w := string(rs[i:j])
			if op, ok := wordOps[strings.ToLower(w)]; ok {
				op.pos = i
				if op.text == "" {
					op.text = w
				}
				out = append(out, op)
			} else {
				out = append(out, token{tWord, w, i})
			}
			i = j
		default:
			return nil, &FilterError{Msg: "непонятный символ «" + string(r) + "»", Pos: i}
		}
	}
	return append(out, token{kind: tEOF, pos: len(rs)}), nil
}

// ---------- парсер ----------

type parser struct {
	toks  []token
	i     int
	depth int
	want  map[string]bool
}

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) next() token {
	t := p.toks[p.i]
	if t.kind != tEOF {
		p.i++
	}
	return t
}

func (p *parser) or() (fnode, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tOr {
		p.next()
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		l = orNode{l, r}
	}
	return l, nil
}

func (p *parser) and() (fnode, error) {
	l, err := p.unary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tAnd {
		p.next()
		r, err := p.unary()
		if err != nil {
			return nil, err
		}
		l = andNode{l, r}
	}
	return l, nil
}

func (p *parser) unary() (fnode, error) {
	if p.depth++; p.depth > maxFilterDepth {
		return nil, &FilterError{Msg: "слишком глубокая вложенность", Pos: p.peek().pos}
	}
	defer func() { p.depth-- }()
	t := p.next()
	switch t.kind {
	case tNot:
		n, err := p.unary()
		if err != nil {
			return nil, err
		}
		return notNode{n}, nil
	case tLParen:
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if c := p.next(); c.kind != tRParen {
			return nil, &FilterError{Msg: "нет закрывающей скобки", Pos: c.pos}
		}
		return n, nil
	case tWord:
		return p.test(t)
	case tEOF:
		return nil, &FilterError{Msg: "фильтр оборвался: нужно поле или протокол", Pos: t.pos}
	}
	return nil, &FilterError{Msg: "ожидалось поле или протокол, а не «" + t.text + "»", Pos: t.pos}
}

func (p *parser) test(f token) (fnode, error) {
	name := strings.ToLower(f.text)
	if _, ok := FieldInfo[name]; !ok {
		return nil, &FilterError{Msg: "неизвестное поле или протокол «" + f.text + "»", Pos: f.pos}
	}
	p.want[name] = true
	for _, extra := range fieldNeeds[name] {
		p.want[extra] = true
	}
	n := &testNode{field: name}
	op := p.peek()
	switch op.kind {
	case tCmp:
		p.next()
		n.op = op.text
		l, err := p.literal()
		if err != nil {
			return nil, err
		}
		if n.op != "==" && n.op != "!=" && !l.isN {
			return nil, &FilterError{Msg: "«" + n.op + "» сравнивает только числа", Pos: op.pos}
		}
		n.lits = []lit{l}
	case tContains:
		p.next()
		n.op = "contains"
		l, err := p.literal()
		if err != nil {
			return nil, err
		}
		if l.bytes != nil {
			l.s = string(l.bytes)
		}
		n.lits = []lit{l}
	case tMatches:
		p.next()
		n.op = "matches"
		l, err := p.literal()
		if err != nil {
			return nil, err
		}
		if len(l.s) > maxRegexpLen {
			return nil, &FilterError{Msg: "слишком длинное регулярное выражение", Pos: op.pos}
		}
		// RE2 работает за линейное время: злое выражение не повесит агента.
		re, err := regexp.Compile(l.s)
		if err != nil {
			return nil, &FilterError{Msg: "неверное регулярное выражение: " + err.Error(), Pos: op.pos}
		}
		n.re = re
	case tIn:
		p.next()
		n.op = "=="
		if b := p.next(); b.kind != tLBrace {
			return nil, &FilterError{Msg: "после in нужна «{»", Pos: b.pos}
		}
		for p.peek().kind != tRBrace {
			if p.peek().kind == tComma {
				p.next()
				continue
			}
			if p.peek().kind == tEOF {
				return nil, &FilterError{Msg: "нет закрывающей «}»", Pos: p.peek().pos}
			}
			l, err := p.literal()
			if err != nil {
				return nil, err
			}
			n.lits = append(n.lits, l)
		}
		p.next()
		if len(n.lits) == 0 {
			return nil, &FilterError{Msg: "пустой список в { }", Pos: op.pos}
		}
	}
	return n, nil
}

type lit struct {
	s     string
	n     uint64
	isN   bool
	ip    netip.Addr
	pfx   netip.Prefix
	isPfx bool
	bytes []byte // 16:03:01 — байты для contains
}

var byteSeq = regexp.MustCompile(`^[0-9a-fA-F]{2}([:.-][0-9a-fA-F]{2})+$`)

func (p *parser) literal() (lit, error) {
	t := p.next()
	switch t.kind {
	case tString:
		return lit{s: t.text}, nil
	case tWord:
	default:
		return lit{}, &FilterError{Msg: "нужно значение", Pos: t.pos}
	}
	w := t.text
	l := lit{s: w}
	switch lw := strings.ToLower(w); {
	case lw == "true":
		l.n, l.isN = 1, true
	case lw == "false":
		l.n, l.isN = 0, true
	}
	if n, err := strconv.ParseUint(w, 0, 64); err == nil {
		l.n, l.isN = n, true
	}
	if a, err := netip.ParseAddr(w); err == nil {
		l.ip = a.Unmap()
	} else if pf, err := netip.ParsePrefix(w); err == nil {
		l.pfx, l.isPfx = pf.Masked(), true
	}
	if hw, err := net.ParseMAC(w); err == nil && len(hw) == 6 {
		l.s = hw.String()
	}
	if byteSeq.MatchString(w) {
		l.bytes, _ = hex.DecodeString(strings.NewReplacer(":", "", ".", "", "-", "").Replace(w))
	}
	return l, nil
}

// ---------- вычисление ----------

type evalCtx struct {
	fr *Frame
	r  *Result
}

func (c *evalCtx) values(field string) ([]val, bool) {
	if field == "frame" {
		return []val{{s: string(c.fr.Data)}}, true
	}
	vs, ok := c.r.fields[field]
	return vs, ok
}

type fnode interface{ eval(*evalCtx) bool }

type orNode struct{ l, r fnode }
type andNode struct{ l, r fnode }
type notNode struct{ n fnode }

func (n orNode) eval(c *evalCtx) bool  { return n.l.eval(c) || n.r.eval(c) }
func (n andNode) eval(c *evalCtx) bool { return n.l.eval(c) && n.r.eval(c) }
func (n notNode) eval(c *evalCtx) bool { return !n.n.eval(c) }

type testNode struct {
	field string
	op    string
	lits  []lit
	re    *regexp.Regexp
}

func (n *testNode) eval(c *evalCtx) bool {
	vs, ok := c.values(n.field)
	if !ok || len(vs) == 0 {
		return false
	}
	switch n.op {
	case "":
		return true
	case "!=":
		for _, v := range vs {
			if equal(v, n.lits[0]) {
				return false
			}
		}
		return true
	case "contains":
		for _, v := range vs {
			if strings.Contains(v.s, n.lits[0].s) || n.lits[0].bytes == nil && containsFold(v, n.lits[0].s) {
				return true
			}
		}
		return false
	case "matches":
		for _, v := range vs {
			if n.re.MatchString(v.s) {
				return true
			}
		}
		return false
	}
	for _, v := range vs {
		for _, l := range n.lits {
			if compare(v, n.op, l) {
				return true
			}
		}
	}
	return false
}

// containsFold: MAC-адреса сравниваем без учёта регистра.
func containsFold(v val, s string) bool {
	return len(v.s) == 17 && strings.Count(v.s, ":") == 5 && strings.Contains(v.s, strings.ToLower(s))
}

func equal(v val, l lit) bool {
	if v.ip.IsValid() {
		a := v.ip.Unmap()
		if l.isPfx {
			return l.pfx.Contains(a)
		}
		if l.ip.IsValid() {
			return a == l.ip
		}
	}
	if v.isN && l.isN {
		return v.n == l.n
	}
	if l.bytes != nil && len(v.s) == len(l.bytes) && !v.isN && !v.ip.IsValid() && !strings.Contains(v.s, ":") {
		return bytes.Equal([]byte(v.s), l.bytes)
	}
	return v.s == l.s
}

func compare(v val, op string, l lit) bool {
	switch op {
	case "==":
		return equal(v, l)
	case "!=":
		return !equal(v, l)
	}
	if !v.isN || !l.isN {
		return false
	}
	switch op {
	case ">":
		return v.n > l.n
	case "<":
		return v.n < l.n
	case ">=":
		return v.n >= l.n
	case "<=":
		return v.n <= l.n
	}
	return false
}

// ErrNoFrame: кадра с таким номером нет.
var ErrNoFrame = errors.New("такого пакета нет: возможно, захват начали заново")
