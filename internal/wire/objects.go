package wire

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Файлы из трафика, как «Export Objects» в Wireshark: HTTP без шифрования
// (скачанное и отправленное) и FTP. Содержимое HTTPS зашифровано, файлов
// оттуда не достать. Данные прислал кто угодно, поэтому у числа файлов, у
// заголовков и у распаковки есть пределы, а имя файла очищается.

const (
	MaxObjects    = 5000
	maxObjectSize = 64 << 20  // после распаковки
	maxUnpack     = 512 << 20 // распаковываем за один проход, всего
	maxHTTPHead   = 64 << 10
	maxParts      = 100 // файлов в одной отправленной форме
)

// Object это файл, найденный в трафике.
type Object struct {
	ID       string `json:"id"`
	No       int    `json:"no"` // пакет, с которого начинается
	Proto    string `json:"proto"`
	Upload   bool   `json:"upload,omitempty"` // отправлен, а не скачан
	Host     string `json:"host"`
	Peer     string `json:"peer"` // кому или от кого
	Name     string `json:"name"`
	URL      string `json:"url,omitempty"`
	Type     string `json:"type,omitempty"` // как назвал отправитель
	Status   int    `json:"status,omitempty"`
	Size     int    `json:"size"`
	Lost     int64  `json:"lost,omitempty"`     // байт не попало в захват
	Open     bool   `json:"open,omitempty"`     // конца файла не видно
	Partial  bool   `json:"partial,omitempty"`  // сервер прислал только часть (206)
	Encoding string `json:"encoding,omitempty"` // осталось сжатым: распаковать не вышло
	Proc     string `json:"proc,omitempty"`
}

// Objects это ответ /api/wire/objects.
type Objects struct {
	Objects []Object `json:"objects"`
	More    bool     `json:"more,omitempty"` // показаны не все
	Pending bool     `json:"pending,omitempty"`
}

// ErrNoObject: файла с таким номером нет.
var ErrNoObject = errors.New("такого файла уже нет: список пакетов изменился, откройте файлы заново")

var errEnough = errors.New("хватит")

// ObjectList ищет файлы в соединениях, у которых хоть один пакет подходит под
// фильтр отображения.
func (s *Session) ObjectList(ctx context.Context, expr string) (Objects, error) {
	res := Objects{Objects: []Object{}}
	err := s.EachObject(ctx, expr, func(o Object, _ []byte) error {
		if len(res.Objects) >= MaxObjects {
			res.More = true
			return errEnough
		}
		res.Objects = append(res.Objects, o)
		return nil
	})
	if errors.Is(err, errEnough) {
		err = nil
	}
	slices.SortStableFunc(res.Objects, func(a, b Object) int { return a.No - b.No })
	_, _, res.Pending, _ = s.Matched(expr)
	return res, err
}

// lockObjects: сборка файлов занимает много памяти, поэтому идёт по одной.
// Ждём не дольше, чем ждёт сам запрос.
func (s *Session) lockObjects(ctx context.Context) error {
	select {
	case s.objects <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Session) unlockObjects() { <-s.objects }

// EachObject вызывает f для каждого файла. Содержимое действительно только до
// возврата из f.
func (s *Session) EachObject(ctx context.Context, expr string, f func(Object, []byte) error) error {
	if err := s.lockObjects(ctx); err != nil {
		return err
	}
	defer s.unlockObjects()
	picked := map[int32]bool{}
	if expr != "" {
		frames, err := s.Export(expr)
		if err != nil {
			return err
		}
		for _, fr := range frames {
			if fr.net.L4 == 6 {
				picked[fr.stream] = true
			}
		}
	}
	return s.extract(ctx, func(st int32) bool { return expr == "" || picked[st] }, f)
}

// Object возвращает один файл с содержимым.
func (s *Session) Object(ctx context.Context, id string) (Object, []byte, error) {
	if err := s.lockObjects(ctx); err != nil {
		return Object{}, nil, err
	}
	defer s.unlockObjects()
	var gen uint64
	var st int32
	if c, err := fmt.Sscanf(id, "%d-%d-", &gen, &st); err != nil || c != 2 {
		return Object{}, nil, ErrNoObject
	}
	var obj Object
	var body []byte
	err := s.extract(ctx, func(x int32) bool { return x == st }, func(o Object, b []byte) error {
		if o.ID != id {
			return nil
		}
		obj, body = o, b
		return errEnough
	})
	if err == nil {
		err = ErrNoObject
	} else if errors.Is(err, errEnough) {
		err = nil
	}
	return obj, body, err
}

type extractor struct {
	gen    uint64
	stream int32
	seen   map[int]int // сколько файлов начинается в пакете
	budget int64       // сколько ещё можно распаковать
	frames []*Frame
	f      func(Object, []byte) error
}

func (s *Session) extract(ctx context.Context, want func(int32) bool, f func(Object, []byte) error) error {
	frames, gen, _ := s.snapshot()
	streams := map[int32][]*Frame{}
	http := map[int32]bool{}
	var order, control []int32
	for _, fr := range frames {
		if fr.net.L4 != 6 {
			continue
		}
		if streams[fr.stream] == nil {
			order = append(order, fr.stream)
			if fr.net.DPort == 21 || fr.net.SPort == 21 {
				control = append(control, fr.stream)
			}
		}
		streams[fr.stream] = append(streams[fr.stream], fr)
		http[fr.stream] = http[fr.stream] || strings.Contains(fr.path, "http")
	}
	x := &extractor{gen: gen, budget: maxUnpack, frames: frames, f: f}
	ftp := map[int32]ftpFile{}
	byAddr := map[netip.AddrPort][]int32{}
	if len(control) > 0 {
		for _, st := range order {
			k := streams[st][0].net
			for _, ep := range []netip.AddrPort{netip.AddrPortFrom(k.Dst, k.DPort), netip.AddrPortFrom(k.Src, k.SPort)} {
				byAddr[ep] = append(byAddr[ep], st)
			}
		}
	}
	for _, c := range control {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		findFTP(streams[c], c, streams, byAddr, ftp)
	}
	for _, st := range order {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		x.stream, x.seen = st, map[int]int{}
		var err error
		if file, ok := ftp[st]; ok {
			if want(st) || want(file.control) {
				err = x.ftp(file, streams[st])
			}
		} else if http[st] && want(st) {
			for _, c := range connections(streams[st]) {
				if err = x.http(c); err != nil {
					break
				}
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (x *extractor) emit(o Object, body []byte) error {
	if len(body) == 0 {
		return nil
	}
	// Номер от пакета, а не по счёту: при живом захвате файлы прибавляются.
	o.ID = fmt.Sprintf("%d-%d-%d-%d", x.gen, x.stream, o.No, x.seen[o.No])
	x.seen[o.No]++
	o.Size = len(body)
	if o.No > 0 && o.No <= len(x.frames) {
		o.Proc = x.frames[o.No-1].row.Proc
	}
	o.Name = cleanFileName(o.Name)
	if o.Name == "" {
		o.Name = "file-" + strconv.Itoa(o.No)
	}
	if path.Ext(o.Name) == "" {
		o.Name += extFor(o.Type)
	}
	return x.f(o, body)
}

// ---------- HTTP ----------

type httpMsg struct {
	no      int
	method  string // у запроса
	uri     string
	status  int // у ответа
	head    map[string]string
	body    []byte
	lost    int64
	open    bool
	noReply bool // запросу уже нашли ответ
}

// sides решает по содержимому, кто клиент: начало соединения могло не попасть
// в захват.
func (c *conn) sides() (req, resp *flow) {
	req, resp = &c[0], &c[1]
	if n := req.next(0); n >= 0 && bytes.HasPrefix(req.from(n), []byte("HTTP/")) {
		req, resp = resp, req
	} else if n := resp.next(0); n >= 0 && !bytes.HasPrefix(resp.from(n), []byte("HTTP/")) {
		req, resp = resp, req
	}
	return req, resp
}

func (x *extractor) http(c *conn) error {
	req, resp := c.sides()
	asks := parseHTTP(req, nil)
	for i := range asks {
		if err := x.upload(&asks[i], req.dst); err != nil {
			return err
		}
	}
	whole := len(req.runs) <= 1
	answers := parseHTTP(resp, func(no int) *httpMsg { return pairRequest(asks, no, whole) })
	for i := range answers {
		if err := x.download(&answers[i], req.dst); err != nil {
			return err
		}
	}
	return nil
}

// pairRequest находит запрос, на который пришёл ответ. Ответы идут в порядке
// запросов, но если часть запросов потеряна, берём последний перед ответом.
func pairRequest(asks []httpMsg, no int, whole bool) *httpMsg {
	var found *httpMsg
	for i := range asks {
		a := &asks[i]
		if a.no > no {
			break
		}
		if !a.noReply {
			found = a
			if whole {
				break
			}
		}
	}
	if found != nil {
		found.noReply = true
	}
	return found
}

// parseHTTP разбирает сообщения одно за другим. ask находит запрос по номеру
// пакета с ответом, nil: разбираем сами запросы.
func parseHTTP(f *flow, ask func(no int) *httpMsg) []httpMsg {
	var out []httpMsg
	for pos := f.next(0); pos >= 0 && len(out) < MaxObjects; {
		data := f.from(pos)
		if !looksHTTP(data) { // потеряли место: ищем следующее сообщение
			pos = f.next(pos + 1)
			continue
		}
		m, n := parseHead(data)
		if n == 0 {
			pos = f.next(pos + 1)
			continue
		}
		m.no = f.packet(pos)
		start := pos + int64(n)
		var q *httpMsg
		if ask != nil {
			if m.status == 0 {
				pos = f.next(pos + 1)
				continue
			}
			if m.status >= 100 && m.status < 200 {
				if m.status == 101 { // дальше уже не HTTP (например, WebSocket)
					return out
				}
				pos = start
				continue
			}
			q = ask(m.no)
			if q != nil {
				m.method, m.uri = q.method, q.uri
				if m.head["host"] == "" {
					m.head["host"] = q.head["host"]
				}
				if q.method == "CONNECT" && m.status < 300 {
					return out
				}
			}
		} else if m.method == "" {
			pos = f.next(pos + 1)
			continue
		}
		end := start
		size, sizeErr := strconv.ParseInt(m.head["content-length"], 10, 64)
		switch {
		case ask != nil && (m.status == 204 || m.status == 304 || m.method == "HEAD"):
		case strings.Contains(strings.ToLower(m.head["transfer-encoding"]), "chunked"):
			body, used, done := dechunk(f.from(start))
			m.body, m.open, end = body, !done, start+int64(used)
			if !done {
				end = f.next(max(end, start+1))
			}
		case sizeErr == nil && size >= 0 && size < 1<<40:
			end = start + size
			m.body, m.lost = f.slice(start, end)
			if end > f.end() && !f.fin { // передача ещё идёт
				m.open = true
			}
		case ask != nil: // без длины: до конца соединения
			m.body, m.lost = f.slice(start, max(f.end(), start))
			m.open, end = !f.fin, -1
		}
		out = append(out, m)
		if end < 0 {
			break
		}
		pos = end
		if pos >= f.end() {
			break
		}
	}
	return out
}

// parseHead разбирает первую строку и заголовки. n: где начинается тело, 0:
// заголовки не закончились.
func parseHead(b []byte) (m httpMsg, n int) {
	i := bytes.Index(b[:min(len(b), maxHTTPHead)], []byte("\r\n\r\n"))
	if i < 0 {
		return m, 0
	}
	m.head = map[string]string{}
	for k, line := range strings.SplitN(string(b[:i]), "\r\n", maxHTTPLines) {
		if k == 0 {
			p := strings.SplitN(line, " ", 3)
			if strings.HasPrefix(line, "HTTP/") {
				if len(p) > 1 {
					m.status, _ = strconv.Atoi(p[1])
				}
			} else if len(p) > 1 {
				m.method, m.uri = p[0], p[1]
			}
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if _, dup := m.head[name]; ok && !dup {
			m.head[name] = strings.TrimSpace(value)
		}
	}
	return m, i + 4
}

// dechunk собирает тело, присланное частями. used: сколько байт заняло.
func dechunk(b []byte) (body []byte, used int, done bool) {
	for {
		i := bytes.Index(b[used:min(len(b), used+256)], []byte("\r\n"))
		if i < 0 {
			return body, used, false
		}
		line, _, _ := strings.Cut(string(b[used:used+i]), ";")
		n, err := strconv.ParseUint(strings.TrimSpace(line), 16, 40)
		if err != nil {
			return body, used, false
		}
		used += i + 2
		if n == 0 { // после последней части бывают ещё заголовки
			for {
				j := bytes.Index(b[used:min(len(b), used+maxHTTPHead)], []byte("\r\n"))
				if j < 0 {
					return body, used, true
				}
				used += j + 2
				if j == 0 {
					return body, used, true
				}
			}
		}
		if uint64(len(b)-used) < n {
			return append(body, b[used:]...), len(b), false
		}
		body = append(body, b[used:used+int(n)]...)
		used += int(n)
		if !bytes.HasPrefix(b[used:], []byte("\r\n")) {
			return body, used, false
		}
		used += 2
	}
}

// unpack снимает сжатие, с которым сервер передал файл. left: каким сжатием
// файл остался сжат, если распаковать нельзя.
func (x *extractor) unpack(body []byte, encoding string) (out []byte, left string) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	if enc == "" || enc == "identity" || len(body) == 0 {
		return body, ""
	}
	left = printable([]byte(enc), 32)
	var r io.Reader
	var err error
	switch enc {
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate": // по стандарту zlib, но бывает и без его заголовка
		if r, err = zlib.NewReader(bytes.NewReader(body)); err != nil {
			r, err = flate.NewReader(bytes.NewReader(body)), nil
		}
	default:
		return body, left
	}
	limit := min(x.budget, maxObjectSize)
	if err != nil || limit <= 0 {
		return body, left
	}
	out, err = io.ReadAll(io.LimitReader(r, limit+1))
	x.budget -= int64(len(out))
	if int64(len(out)) > limit || len(out) == 0 {
		return body, left // бомба или мусор: отдаём как есть
	}
	return out, "" // ошибка в конце значит, что файл обрезан: это уже отмечено
}

func (x *extractor) download(m *httpMsg, server string) error {
	o := Object{No: m.no, Proto: "HTTP", Host: hostOf(m, server), Peer: server, Status: m.status,
		Lost: m.lost, Open: m.open, Partial: m.status == 206, Type: mediaType(m.head["content-type"])}
	o.URL, o.Name = urlOf(m)
	if _, p, err := mime.ParseMediaType(m.head["content-disposition"]); err == nil && p["filename"] != "" {
		o.Name = p["filename"]
	}
	var body []byte
	body, o.Encoding = x.unpack(m.body, m.head["content-encoding"])
	return x.emit(o, body)
}

func (x *extractor) upload(m *httpMsg, server string) error {
	o := Object{No: m.no, Proto: "HTTP", Upload: true, Host: hostOf(m, server), Peer: server,
		Lost: m.lost, Open: m.open, Type: mediaType(m.head["content-type"])}
	o.URL, o.Name = urlOf(m)
	body := m.body
	body, o.Encoding = x.unpack(body, m.head["content-encoding"])
	_, p, err := mime.ParseMediaType(m.head["content-type"])
	if err != nil || o.Type != "multipart/form-data" || p["boundary"] == "" {
		return x.emit(o, body)
	}
	// Форма с файлами: достаём сами файлы.
	found := false
	mr := multipart.NewReader(bytes.NewReader(body), p["boundary"])
	for range maxParts {
		part, err := mr.NextRawPart()
		if err != nil {
			break
		}
		if part.FileName() == "" {
			continue
		}
		b, _ := io.ReadAll(part)
		file := o
		file.Name, file.Type = part.FileName(), mediaType(part.Header.Get("Content-Type"))
		found = true
		if err := x.emit(file, b); err != nil {
			return err
		}
	}
	if found {
		return nil
	}
	return x.emit(o, body)
}

func hostOf(m *httpMsg, server string) string {
	if h := printable([]byte(m.head["host"]), 253); h != "" {
		return h
	}
	return server
}

func mediaType(s string) string {
	t, _, _ := strings.Cut(s, ";")
	return printable([]byte(strings.ToLower(strings.TrimSpace(t))), 100)
}

func urlOf(m *httpMsg) (full, name string) {
	if m.uri == "" {
		return "", ""
	}
	u, err := url.Parse(m.uri)
	if err != nil {
		return printable([]byte(m.uri), maxTextLen), ""
	}
	if name = path.Base(u.Path); name == "." || name == "/" {
		name = "index"
	}
	full = m.uri
	if u.Host == "" && m.head["host"] != "" {
		full = "http://" + m.head["host"] + full
	}
	return printable([]byte(full), maxTextLen), name
}

// cleanFileName оставляет от имени то, что безопасно сохранить: без папок,
// управляющих символов и знаков, которые переворачивают текст и прячут
// настоящее расширение.
func cleanFileName(s string) string {
	s = path.Base(strings.ReplaceAll(strings.ToValidUTF8(s, "_"), `\`, "/"))
	s = strings.Map(func(r rune) rune {
		switch {
		case strings.ContainsRune(`/:*?"<>|`, r):
			return '_'
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	s = strings.TrimLeft(strings.TrimSpace(s), ". ")
	if rs := []rune(s); len(rs) > 120 { // расширение сохраняем
		ext := []rune(path.Ext(s))
		if len(ext) > 16 {
			ext = nil
		}
		s = string(rs[:120-len(ext)]) + string(ext)
	}
	return s
}

// extFor подбирает расширение по типу. Свой список, а не mime из системы:
// там на один тип бывает десяток расширений.
func extFor(typ string) string {
	return map[string]string{
		"text/html": ".html", "text/plain": ".txt", "text/css": ".css", "text/csv": ".csv", "text/xml": ".xml",
		"application/xml": ".xml", "application/json": ".json", "application/javascript": ".js", "text/javascript": ".js",
		"image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif", "image/webp": ".webp", "image/svg+xml": ".svg", "image/x-icon": ".ico",
		"application/pdf": ".pdf", "application/zip": ".zip", "application/gzip": ".gz", "audio/mpeg": ".mp3", "video/mp4": ".mp4",
		"application/x-www-form-urlencoded": ".txt",
	}[typ]
}

// ---------- FTP ----------

type ftpFile struct {
	control int32
	name    string
	upload  bool
	server  string
}

var (
	rePasv = regexp.MustCompile(`^227 .*?(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})`)
	reEpsv = regexp.MustCompile(`^229 .*\(\|\|\|(\d{1,5})\|\)`)
	rePort = regexp.MustCompile(`(?i)^PORT \d+,\d+,\d+,\d+,(\d{1,3}),(\d{1,3})`)
	reEprt = regexp.MustCompile(`(?i)^EPRT \|[12]\|[^|]*\|(\d{1,5})\|`)
	reFile = regexp.MustCompile(`(?i)^(RETR|STOR|STOU|APPE) ?(.*)`)
)

const maxFTPLines = 20_000

// findFTP читает управляющее соединение FTP и узнаёт, в каких соединениях
// шли файлы и как они называются.
func findFTP(frames []*Frame, control int32, streams map[int32][]*Frame, byAddr map[netip.AddrPort][]int32, out map[int32]ftpFile) {
	type line struct {
		no     int
		client bool
		text   string
	}
	for _, c := range connections(frames) {
		var lines []line
		client := 0
		if strings.HasSuffix(c[0].src, ":21") {
			client = 1
		}
		for dir := range c {
			for _, r := range c[dir].runs {
				off := r.off
				for l := range bytes.Lines(r.b) {
					if len(lines) >= maxFTPLines {
						break
					}
					lines = append(lines, line{c[dir].packet(off), dir == client, strings.TrimRight(string(l), "\r\n")})
					off += int64(len(l))
				}
			}
		}
		slices.SortStableFunc(lines, func(a, b line) int { return a.no - b.no })
		server, err1 := netip.ParseAddrPort(c[client].dst)
		cl, err2 := netip.ParseAddrPort(c[client].src)
		if err1 != nil || err2 != nil {
			continue
		}
		var ep netip.AddrPort
		epNo := 0
		set := func(a netip.Addr, no int, port string, low ...string) {
			p, _ := strconv.Atoi(port)
			if len(low) > 0 {
				n, _ := strconv.Atoi(low[0])
				p = p<<8 | n
			}
			// Адрес берём из самого соединения: за NAT сервер называет не тот.
			ep, epNo = netip.AddrPortFrom(a, uint16(p)), no
		}
		for _, l := range lines {
			if !l.client {
				if m := rePasv.FindStringSubmatch(l.text); m != nil {
					set(server.Addr(), l.no, m[5], m[6])
				} else if m := reEpsv.FindStringSubmatch(l.text); m != nil {
					set(server.Addr(), l.no, m[1])
				}
				continue
			}
			if m := rePort.FindStringSubmatch(l.text); m != nil {
				set(cl.Addr(), l.no, m[1], m[2])
			} else if m := reEprt.FindStringSubmatch(l.text); m != nil {
				set(cl.Addr(), l.no, m[1])
			} else if m := reFile.FindStringSubmatch(l.text); m != nil && ep.Port() != 0 {
				for _, st := range byAddr[ep] {
					if _, used := out[st]; used || st == control || streams[st][0].No < epNo {
						continue
					}
					out[st] = ftpFile{control, m[2], !strings.EqualFold(m[1], "RETR"), server.String()}
					break
				}
				ep = netip.AddrPort{}
			}
		}
	}
}

func (x *extractor) ftp(file ftpFile, frames []*Frame) error {
	server, err := netip.ParseAddrPort(file.server)
	if err != nil {
		return nil
	}
	for _, c := range connections(frames) {
		for dir := range c {
			f := &c[dir]
			src, err := netip.ParseAddrPort(f.src)
			if err != nil || len(f.runs) == 0 || (src.Addr() == server.Addr()) == file.upload {
				continue
			}
			body, lost := f.slice(0, f.end())
			o := Object{No: f.packet(f.runs[0].off), Proto: "FTP", Upload: file.upload, Host: server.Addr().String(), Peer: file.server,
				Name: file.name, URL: printable([]byte(file.name), maxTextLen), Lost: lost, Open: !f.fin}
			if err := x.emit(o, body); err != nil {
				return err
			}
		}
	}
	return nil
}
