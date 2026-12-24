package carve

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"math/rand"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

func noise(n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(1)).Read(b)
	return b
}

func picture(kind string) []byte {
	var b bytes.Buffer
	m := image.NewGray(image.Rect(0, 0, 40, 30))
	copy(m.Pix, noise(len(m.Pix)))
	switch kind {
	case "png":
		png.Encode(&b, m)
	case "jpeg":
		jpeg.Encode(&b, m, nil)
	case "gif":
		gif.Encode(&b, m, nil)
	}
	return b.Bytes()
}

func zipOf(files ...string) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, n := range files {
		f, _ := w.Create(n)
		f.Write([]byte("содержимое " + n))
	}
	w.Close()
	return b.Bytes()
}

func gzipOf(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func tarOf() []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	w.WriteHeader(&tar.Header{Name: "a.txt", Size: 5, Mode: 0o600})
	w.Write([]byte("hello"))
	w.Close()
	return b.Bytes()
}

func exe() []byte {
	b := make([]byte, 512)
	copy(b, "MZ")
	b[60] = 128
	copy(b[128:], "PE\x00\x00\x64\x86")
	return b
}

func squash() []byte {
	b := make([]byte, 200)
	copy(b, "hsqs")
	b[4], b[28], b[40] = 7, 4, 200
	return b
}

const pem = "-----BEGIN PRIVATE KEY-----\nTk9UIEEgS0VZ\n-----END PRIVATE KEY-----"

func analyze(t testing.TB, name, declared string, b []byte) *Report {
	t.Helper()
	r, err := Analyze(context.Background(), name, declared, b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// Файл узнаётся по содержимому, и его размер находится точно.
func TestKindAndSize(t *testing.T) {
	for id, b := range map[string][]byte{
		"png": picture("png"), "jpeg": picture("jpeg"), "gif": picture("gif"),
		"zip": zipOf("a.txt", "b.txt"), "gzip": gzipOf(noise(3000)), "tar": tarOf(),
		"squashfs": squash(), "key": []byte(pem),
	} {
		r := analyze(t, "x", "", b)
		if r.Kind == nil || r.Kind.ID != id || r.Kind.Size != len(b) || len(r.Found) != 0 {
			t.Errorf("%s: %+v %+v, размер %d", id, r.Kind, r.Found, len(b))
		}
	}
}

// Прошивка: части находятся на своих местах и вырезаются без потерь.
func TestCarveParts(t *testing.T) {
	head := make([]byte, 64+100)
	copy(head, "\x27\x05\x19\x56")
	head[15] = 100
	copy(head[32:], "test image")
	parts := [][]byte{gzipOf(noise(5000)), squash(), picture("png"), []byte(pem)}
	b, want := head, []int{}
	for _, p := range parts {
		b = append(b, make([]byte, 33)...)
		want = append(want, len(b))
		b = append(b, p...)
	}
	r := analyze(t, "fw.bin", "", b)
	if r.Kind == nil || r.Kind.ID != "uimage" || len(r.Found) != len(parts) {
		t.Fatalf("%+v %+v", r.Kind, r.Found)
	}
	for i, p := range parts {
		from, to, _, ok := r.Part(want[i])
		if !ok || !bytes.Equal(b[from:to], p) {
			t.Errorf("часть %d: %d-%d %v", i, from, to, ok)
		}
	}
	if _, _, _, ok := r.Part(5); ok {
		t.Error("части с таким началом нет")
	}
}

func TestWarnings(t *testing.T) {
	for _, c := range []struct {
		name, declared string
		b              []byte
		level, text    string // пусто: предупреждений нет
	}{
		{"photo.png", "image/png", picture("png"), "", ""},
		{"notes.txt", "text/plain", []byte("просто текст"), "", ""},
		{"photo.jpg", "", exe(), "bad", "выдаёт себя"},
		{"file", "image/png", exe(), "bad", "выдаёт себя"},
		{"invoice.pdf.exe", "", exe(), "bad", "двойное расширение"},
		{"setup.exe", "", exe(), "warn", "Это программа"},
		{"photo.png", "", join(picture("png"), zipOf("a")), "warn", "лишние данные"},
		{"photo.png", "", join(picture("png"), exe()), "bad", "спрятана программа"},
		{"a.docx", "", zipOf("word/document.xml", "word/vbaProject.bin"), "bad", "макросы"},
		{"a.zip", "", zipOf("readme.txt", "run.exe"), "warn", "run.exe"},
		{"id", "", []byte("x\n" + pem), "bad", "закрытый ключ"},
		{"data", "", noise(100_000), "warn", "почти случайны"},
	} {
		r := analyze(t, c.name, c.declared, c.b)
		if c.text == "" {
			if len(r.Warnings) > 0 {
				t.Errorf("%s: лишнее %+v", c.name, r.Warnings)
			}
			continue
		}
		if !slices.ContainsFunc(r.Warnings, func(w Warning) bool { return w.Level == c.level && strings.Contains(w.Text, c.text) }) {
			t.Errorf("%s: нет «%s» в %+v", c.name, c.text, r.Warnings)
		}
	}
}

func TestZIPAndOffice(t *testing.T) {
	r := analyze(t, "a", "", zipOf("xl/workbook.xml", "b"))
	if r.Kind.Ext != ".xlsx" || r.Files != 2 || len(r.Entries) != 2 {
		t.Errorf("%+v %+v", r.Kind, r.Entries)
	}
	// Одни подписи без настоящего заголовка: такие строки есть в самих
	// антивирусах, в PacketPulse и в программе file.
	var sigs []byte
	for _, g := range signatures {
		if g.id != "ubi" {
			sigs = append(append(sigs, g.magic...), "text text text"...)
		}
	}
	if r := analyze(t, "a", "", join([]byte("....."), sigs, bytes.Repeat([]byte("text"), 300))); len(r.Found) > 0 {
		t.Errorf("случайные совпадения: %+v", r.Found)
	}
	// Без оглавления архив остаётся одной находкой, а не одной на каждый файл.
	z := zipOf("a", "b", "c")
	r = analyze(t, "a", "", z[:len(z)-30])
	if r.Kind == nil || r.Kind.ID != "zip" || len(r.Found) != 0 {
		t.Errorf("%+v %+v", r.Kind, r.Found)
	}
}

func TestEntropyTextURLs(t *testing.T) {
	r := analyze(t, "a", "", join(make([]byte, 50_000), noise(50_000)))
	if r.Blocks[0] != 0 || r.Blocks[len(r.Blocks)-1] < 7 || len(r.Blocks) > blocks {
		t.Errorf("%v", r.Blocks)
	}
	r = analyze(t, "a", "", []byte(`см. <a href="https://example.org/x?y=1">тут</a>, http://192.0.2.1:80/a. и http://192.0.2.1:80/a foo://bar`))
	if !r.Text || !slices.Equal(r.URLs, []string{"https://example.org/x?y=1", "http://192.0.2.1:80/a"}) {
		t.Errorf("%v %q", r.Text, r.URLs)
	}
}

// Обрыв проверки виден: спрятанное за горой подписей не сойдёт за «чисто».
func TestTruncatedScanWarns(t *testing.T) {
	r := analyze(t, "a", "", join(bytes.Repeat([]byte("GIF8...."), 20_001), exe()))
	if !r.More || len(r.Found) != 0 || len(r.Warnings) == 0 || !strings.Contains(r.Warnings[0].Text, "не до конца") {
		t.Errorf("%v %+v %+v", r.More, r.Found, r.Warnings)
	}
}

// Файл из одних подписей не должен занимать агента надолго.
func TestHostileFileIsFast(t *testing.T) {
	bomb := gzipOf(make([]byte, 40<<20))
	for name, b := range map[string][]byte{
		"zip":  bytes.Repeat([]byte("PK\x03\x04\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00"), 300_000),
		"pdf":  bytes.Repeat([]byte("%PDF-1.4 "), 1_000_000),
		"gzip": bytes.Repeat(bomb[:len(bomb)-20], 8),
	} {
		start := time.Now()
		analyze(t, name, "", b)
		if d := time.Since(start); d > maxTime+5*time.Second {
			t.Errorf("%s: %v", name, d)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Analyze(ctx, "a", "", noise(1000)); err == nil {
		t.Error("отмена не сработала")
	}
}

// replaceWord заменяет только целые слова, как это делает страница.
func replaceWord(s, k string) string {
	for from := 0; ; {
		i := strings.Index(s[from:], k)
		if i < 0 {
			return s
		}
		i += from
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		after, _ := utf8.DecodeRuneInString(s[i+len(k):])
		if unicode.IsLetter(before) || unicode.IsLetter(after) {
			from = i + len(k)
			continue
		}
		s, from = s[:i]+"#"+s[i+len(k):], i+1
	}
}

// Все тексты разбора есть в английском словаре страницы.
func TestEnglishCoversReports(t *testing.T) {
	src, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, m := range regexp.MustCompile(`(?m)^\s*("(?:[^"\\]|\\.)*"):`).FindAllStringSubmatch(string(src), -1) {
		var k string
		if json.Unmarshal([]byte(m[1]), &k) == nil && len([]rune(k)) > 2 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	code := ""
	for _, f := range []string{"carve.go", "signatures.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		code += regexp.MustCompile(`//.*`).ReplaceAllString(string(b), "")
	}
	for _, m := range regexp.MustCompile(`"((?:[^"\\\n]|\\.)*)"`).FindAllStringSubmatch(code, -1) {
		left := m[1]
		for _, k := range keys {
			left = replaceWord(left, k)
		}
		if strings.ContainsFunc(left, func(r rune) bool { return unicode.Is(unicode.Cyrillic, r) }) {
			t.Errorf("нет перевода: %q, осталось %q", m[1], left)
		}
	}
}

func FuzzAnalyze(f *testing.F) {
	for _, b := range [][]byte{picture("png"), picture("jpeg"), picture("gif"), zipOf("a", "word/document.xml"), gzipOf(noise(50)), tarOf(), exe(), squash(), []byte(pem),
		[]byte("%PDF-1.7\n%%EOF\n"), []byte("SQLite format 3\x00\x10\x00"), []byte("\x00\x00\x00\x18ftypisom\x00\x00\x00\x00"), []byte("\x7fELF\x02\x01\x01"), []byte("7z\xbc\xaf\x27\x1c\x00\x04"),
		[]byte("RIFF\x10\x00\x00\x00WEBP"), []byte("BZh91AY&SY"), []byte("http://a.b/")} {
		f.Add(b)
		f.Add(join(noise(20), b, b, noise(20)))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r := analyze(t, "a.jpg", "image/png", b)
		for _, it := range r.Found {
			from, to, _, ok := r.Part(it.Off)
			if !ok || from < 0 || to > len(b) || from >= to {
				t.Fatalf("%+v: %d-%d", it, from, to)
			}
		}
		if r.Kind != nil && (r.Kind.Size < 0 || r.Kind.Size > len(b)) {
			t.Fatalf("%+v", r.Kind)
		}
	})
}
