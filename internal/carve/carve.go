// Package carve разбирает один файл: что это на самом деле, что спрятано
// внутри и насколько случайны его байты. Задачи Binwalk и Foremost. Файл
// только читается: ничего из него не запускается и на диск не пишется.
package carve

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxFile    = 100 << 20
	maxFound   = 500
	maxEntries = 300 // файлов архива показываем
	maxURLs    = 100
	blocks     = 128 // столбиков на графике энтропии
	maxTime    = 10 * time.Second
)

// Item это найденный внутри файл.
type Item struct {
	Off  int    `json:"off"`
	Size int    `json:"size"` // 0: конец неизвестен
	ID   string `json:"id"`
	Name string `json:"name"`
	Note string `json:"note,omitempty"`
	Ext  string `json:"ext"`

	exec, deep bool
}

// Entry это файл внутри архива ZIP.
type Entry struct {
	Name      string `json:"name"`
	Size      uint64 `json:"size"`
	Encrypted bool   `json:"encrypted,omitempty"`
}

// Warning это повод насторожиться. Level: warn или bad.
type Warning struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// Report это итог разбора.
type Report struct {
	Name     string    `json:"name"`
	Size     int       `json:"size"`
	SHA256   string    `json:"sha256"`
	Kind     *Item     `json:"kind,omitempty"` // чем файл является, nil: подпись незнакома
	Text     bool      `json:"text,omitempty"` // обычный текст
	Entropy  float64   `json:"entropy"`        // от 0 до 8 бит на байт
	Blocks   []float64 `json:"blocks"`
	Block    int       `json:"block"` // байт в одном столбике
	Found    []Item    `json:"found"`
	More     bool      `json:"more,omitempty"`
	Entries  []Entry   `json:"entries,omitempty"`
	Files    int       `json:"files,omitempty"` // сколько файлов в архиве всего
	URLs     []string  `json:"urls,omitempty"`
	Warnings []Warning `json:"warnings"`
}

// Analyze разбирает файл. declared: каким типом его назвал отправитель.
func Analyze(ctx context.Context, name, declared string, b []byte) (*Report, error) {
	sum := sha256.Sum256(b)
	r := &Report{Name: name, Size: len(b), SHA256: hex.EncodeToString(sum[:]), Found: []Item{}, Warnings: []Warning{}}
	r.Entropy, r.Blocks, r.Block = entropy(b)
	if err := r.scan(ctx, b); err != nil {
		return nil, err
	}
	r.Text = r.Kind == nil && isText(b)
	if r.Kind != nil && r.Kind.ID == "zip" {
		r.listZIP(b)
	}
	r.URLs = findURLs(b)
	r.warn(b, declared)
	return r, nil
}

// byFirst: подписи по первому байту, чтобы не сравнивать все на каждом месте.
var byFirst = func() (t [256][]*signature) {
	for i := range signatures {
		s := &signatures[i]
		t[s.magic[0]] = append(t[s.magic[0]], s)
	}
	return
}()

func (r *Report) scan(ctx context.Context, b []byte) error {
	probes, stop := 0, time.Now().Add(maxTime)
	for p := 0; p < len(b); p++ {
		if p&0xfffff == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		for _, s := range byFirst[b[p]] {
			off := p - s.at
			if off < 0 || len(b)-p < len(s.magic) || string(b[p:p+len(s.magic)]) != s.magic {
				continue
			}
			// Проверка бывает долгой, а нарочно собранный файл может состоять
			// из одних подписей: ограничиваем и число проверок.
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if probes++; probes > 20_000 || time.Now().After(stop) {
				r.More = true
				return nil
			}
			size, note, ok := s.check(b[off:min(len(b), off+checkWindow(probes))])
			if !ok {
				continue
			}
			it := Item{off, size, s.id, s.name, note, s.ext, s.exec, s.deep}
			if s.id == "riff" {
				it.Ext = "." + strings.ToLower(note)
			}
			// ZIP без оглавления: каждый его файл начинается с той же подписи.
			if s.id == "zip" && size == 0 && r.hasOpenZIP() {
				break
			}
			if off == 0 && r.Kind == nil {
				r.Kind = &it
			} else if len(r.Found) >= maxFound {
				r.More = true
				return nil
			} else {
				r.Found = append(r.Found, it)
			}
			// Внутрь картинки или архива не смотрим: там его собственные части.
			if size > 0 && !s.deep && off+size > p+1 {
				p = off + size - 1
			}
			break
		}
	}
	sort.SliceStable(r.Found, func(i, j int) bool { return r.Found[i].Off < r.Found[j].Off })
	return nil
}

func (r *Report) hasOpenZIP() bool {
	open := func(it Item) bool { return it.ID == "zip" && it.Size == 0 }
	return r.Kind != nil && open(*r.Kind) || slices.ContainsFunc(r.Found, open)
}

// Part возвращает границы находки, которая начинается с off. Если конец
// неизвестен, часть тянется до следующей находки или до конца файла.
func (r *Report) Part(off int) (from, to int, ext string, ok bool) {
	for i, f := range r.Found {
		if f.Off != off {
			continue
		}
		switch {
		case f.Size > 0:
			return off, off + f.Size, f.Ext, true
		case i+1 < len(r.Found) && r.Found[i+1].Off > off:
			return off, r.Found[i+1].Off, f.Ext, true
		}
		return off, r.Size, f.Ext, true
	}
	return 0, 0, "", false
}

// checkWindow: сколько байт видит проверка. Первым находкам хватает на любой
// файл, дальше окно меньше, чтобы время не росло как квадрат размера.
func checkWindow(probes int) int {
	if probes <= 64 {
		return MaxFile
	}
	return 1 << 20
}

func entropy(b []byte) (all float64, per []float64, block int) {
	per = []float64{}
	if len(b) == 0 {
		return 0, per, 0
	}
	block = max((len(b)+blocks-1)/blocks, 256)
	var total [256]int
	for p := 0; p < len(b); p += block {
		var n [256]int
		for _, c := range b[p:min(len(b), p+block)] {
			n[c]++
		}
		for i, v := range n {
			total[i] += v
		}
		per = append(per, math.Round(shannon(&n)*100)/100)
	}
	return math.Round(shannon(&total)*100) / 100, per, block
}

func shannon(n *[256]int) float64 {
	sum := 0
	for _, v := range n {
		sum += v
	}
	e := 0.0
	for _, v := range n {
		if v > 0 {
			p := float64(v) / float64(sum)
			e -= p * math.Log2(p)
		}
	}
	return e
}

func isText(b []byte) bool {
	b = b[:min(len(b), 8192)]
	bad := 0
	for len(b) > 0 {
		c, n := utf8.DecodeRune(b)
		if c == utf8.RuneError && n == 1 && len(b) > 3 || c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			bad++
		}
		b = b[n:]
	}
	return bad == 0
}

func (r *Report) listZIP(b []byte) {
	if r.Kind.Size > 0 {
		b = b[:r.Kind.Size]
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if zr == nil || err != nil && len(zr.File) == 0 {
		return
	}
	r.Files = len(zr.File)
	macros, locked, program := false, false, ""
	for _, f := range zr.File {
		name := clean(f.Name, 200)
		if len(r.Entries) < maxEntries {
			r.Entries = append(r.Entries, Entry{name, f.UncompressedSize64, f.Flags&1 != 0})
		}
		locked = locked || f.Flags&1 != 0
		macros = macros || strings.HasSuffix(f.Name, "vbaProject.bin")
		if program == "" && runs[strings.ToLower(path.Ext(f.Name))] {
			program = name
		}
		switch f.Name {
		case "word/document.xml":
			r.Kind.Name, r.Kind.Ext = "Документ Word", ".docx"
		case "xl/workbook.xml":
			r.Kind.Name, r.Kind.Ext = "Таблица Excel", ".xlsx"
		case "ppt/presentation.xml":
			r.Kind.Name, r.Kind.Ext = "Презентация PowerPoint", ".pptx"
		case "AndroidManifest.xml":
			r.Kind.Name, r.Kind.Ext, r.Kind.exec = "Приложение Android (APK)", ".apk", true
		case "META-INF/MANIFEST.MF":
			if r.Kind.Ext == ".zip" {
				r.Kind.Name, r.Kind.Ext, r.Kind.exec = "Программа Java (JAR)", ".jar", true
			}
		}
	}
	if macros {
		r.add("bad", "В документе есть макросы: это программа, которая может запуститься при открытии. Так часто распространяют вирусы.")
	}
	if locked {
		r.add("warn", "Архив закрыт паролем: антивирус не может заглянуть внутрь.")
	}
	if program != "" && !r.Kind.exec {
		r.add("warn", "В архиве лежит программа: "+program)
	}
}

// runs: расширения, которые запускаются двойным щелчком.
var runs = map[string]bool{".exe": true, ".scr": true, ".com": true, ".bat": true, ".cmd": true, ".js": true, ".vbs": true, ".ps1": true,
	".msi": true, ".lnk": true, ".hta": true, ".jar": true, ".apk": true, ".command": true, ".pkg": true, ".dmg": true, ".app": true}

// harmless: расширения, под которыми программы прячут.
var harmless = map[string]bool{".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".pdf": true, ".doc": true, ".docx": true,
	".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true, ".txt": true, ".mp3": true, ".mp4": true, ".avi": true, ".mov": true, ".csv": true, ".rtf": true,
	".css": true, ".html": true, ".htm": true, ".json": true, ".xml": true, ".ico": true, ".svg": true}

func (r *Report) add(level, text string) { r.Warnings = append(r.Warnings, Warning{level, text}) }

func (r *Report) warn(b []byte, declared string) {
	if r.More {
		r.add("warn", "Файл проверен не до конца: в нём слишком много похожего на вложенные файлы. Внутри может быть и то, чего здесь нет.")
	}
	ext := strings.ToLower(path.Ext(r.Name))
	inner := strings.ToLower(path.Ext(strings.TrimSuffix(r.Name, path.Ext(r.Name))))
	exec := r.Kind != nil && r.Kind.exec
	media := strings.HasPrefix(declared, "image/") || strings.HasPrefix(declared, "video/") || strings.HasPrefix(declared, "audio/") ||
		strings.HasPrefix(declared, "text/") || declared == "application/pdf"
	switch {
	case exec && (harmless[ext] || media):
		r.add("bad", "Это программа, а по имени или типу файл выдаёт себя за другое. Не запускайте его.")
	case runs[ext] && harmless[inner]:
		r.add("bad", "У файла двойное расширение: так программу выдают за документ или картинку.")
	case exec:
		r.add("warn", "Это программа. Запускайте её, только если знаете, откуда она.")
	}
	if r.Kind != nil && r.Kind.Size > 0 && !r.Kind.deep {
		tail := b[r.Kind.Size:]
		if n := len(bytes.Trim(tail, "\x00\r\n \xff")); n > 0 {
			r.add("warn", "После конца файла есть лишние данные, байт: "+itoa(len(tail))+". Так прячут одно в другом, но бывает и безобидно.")
		}
	}
	if r.Kind != nil && !r.Kind.exec && !r.Kind.deep {
		if i := slices.IndexFunc(r.Found, func(f Item) bool { return f.exec }); i >= 0 {
			r.add("bad", "Внутри спрятана программа. В обычных документах и картинках её не бывает.")
		}
	}
	if r.Kind != nil && r.Kind.ID == "key" {
		r.add("bad", keyWarning)
		return
	}
	for _, f := range r.Found {
		if f.ID == "key" {
			r.add("bad", keyWarning)
			break
		}
	}
	if r.Kind == nil && !r.Text && len(r.Found) == 0 && len(b) >= 4096 && r.Entropy > 7.9 {
		r.add("warn", "Формат незнаком, а байты почти случайны: файл зашифрован или сжат неизвестным способом.")
	}
}

const keyWarning = "Внутри закрытый ключ. Кто его видел, может выдать себя за владельца: такой ключ пора сменить."

// findURLs ищет адреса по «://»: так быстрее, чем регулярным выражением.
func findURLs(b []byte) []string {
	var res []string
	seen := map[string]bool{}
	for p := 0; len(res) < maxURLs; {
		i := bytes.Index(b[p:], []byte("://"))
		if i < 0 {
			break
		}
		at := p + i
		p = at + 3
		scheme := ""
		for _, s := range []string{"https", "http", "ftp"} {
			if bytes.HasSuffix(b[:at], []byte(s)) {
				scheme = s
				break
			}
		}
		if scheme == "" {
			continue
		}
		end := p
		for end < len(b) && end-p < 300 && b[end] > ' ' && b[end] < 0x7f && !strings.ContainsRune("\"'<>()\\`{}|", rune(b[end])) {
			end++
		}
		rest := strings.TrimRight(string(b[p:end]), ".,;")
		p = end
		if len(rest) < 3 || !isAlnum(rest[0]) && rest[0] != '[' {
			continue
		}
		if u := scheme + "://" + rest; !seen[u] {
			seen[u] = true
			res = append(res, u)
		}
	}
	return res
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// clean оставляет печатные символы: строку прислал кто угодно.
func clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '.'
		}
		return r
	}, s)
	if rs := []rune(s); len(rs) > limit {
		s = string(rs[:limit]) + "…"
	}
	return s
}

func itoa(n int) string { return strconv.Itoa(n) }
