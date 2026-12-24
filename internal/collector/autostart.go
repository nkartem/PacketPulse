package collector

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Автозапуск: что стартует само, без вас. Через него закрепляются и обычные
// помощники программ, и вредоносные. Агент только читает: ничего не
// выключает и не удаляет.

// AutostartItem это одна запись. Kind: agent (при входе), daemon (при
// включении, обычно с правами администратора) или cron.
type AutostartItem struct {
	Label    string    `json:"label"`
	Kind     string    `json:"kind"`
	File     string    `json:"file,omitempty"`
	Program  string    `json:"program,omitempty"`
	Script   string    `json:"script,omitempty"` // что запускает sh, python и подобные
	When     []string  `json:"when"`
	Every    int       `json:"every,omitempty"` // секунд
	Root     bool      `json:"root,omitempty"`
	Disabled bool      `json:"disabled,omitempty"`
	Sign     Signature `json:"sign"`
	Notes    []Note    `json:"notes"`

	inline string // команда прямо в записи: в ней бывают ключи, странице не отдаём
}

// AutostartInfo это ответ для окна «Автозапуск».
type AutostartInfo struct {
	Supported bool            `json:"supported"`
	Items     []AutostartItem `json:"items"`
	Failed    []string        `json:"failed"` // файлы, которые не удалось прочитать
}

// ---------- plist ----------

const maxPlistDepth = 32

// parsePlist разбирает XML plist в map, []any, string, int, bool.
func parsePlist(b []byte) (map[string]any, error) {
	// Заголовок пропускаем: в нём бывают ошибки (version=1.0 без кавычек),
	// которые macOS прощает, а разборщик XML нет.
	if i := bytes.Index(b, []byte("<plist")); i >= 0 {
		if j := bytes.IndexByte(b[i:], '>'); j >= 0 {
			b = b[i+j+1:]
		}
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		if s, ok := t.(xml.StartElement); ok && s.Name.Local != "plist" {
			v, err := plistValue(d, s, 0)
			if m, ok := v.(map[string]any); ok && err == nil {
				return m, nil
			}
			return nil, errors.Join(err, errors.New("в plist нет словаря"))
		}
	}
}

func plistValue(d *xml.Decoder, s xml.StartElement, depth int) (any, error) {
	if depth > maxPlistDepth {
		return nil, errors.New("слишком глубокий plist")
	}
	switch s.Name.Local {
	case "true", "false":
		return s.Name.Local == "true", d.Skip()
	case "dict", "array":
		m, list, key := map[string]any{}, []any{}, ""
		for {
			t, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch t := t.(type) {
			case xml.EndElement:
				if s.Name.Local == "dict" {
					return m, nil
				}
				return list, nil
			case xml.StartElement:
				v, err := plistValue(d, t, depth+1)
				if err != nil {
					return nil, err
				}
				if t.Name.Local == "key" {
					key, _ = v.(string)
				} else {
					m[key] = v
					list = append(list, v)
				}
			}
		}
	}
	var text string
	if err := d.DecodeElement(&text, &s); err != nil {
		return nil, err
	}
	if s.Name.Local == "integer" {
		n, _ := strconv.Atoi(strings.TrimSpace(text))
		return n, nil
	}
	return text, nil
}

// ---------- запись launchd ----------

const (
	whenLogin    = "при входе в систему"
	whenBoot     = "при включении Mac"
	whenKeep     = "перезапускается, если закрылась"
	whenSchedule = "по расписанию"
	whenEvery    = "через равные промежутки"
	whenWatch    = "когда меняется файл или папка"
	whenDemand   = "по запросу другой программы"
)

var reInterp = regexp.MustCompile(`^(sh|bash|zsh|dash|ksh|csh|tcsh|env|osascript|node|ruby|perl[\d.]*|python[\d.]*|php)$`)

// launchItem превращает plist в запись автозапуска.
func launchItem(file, kind string, m map[string]any) AutostartItem {
	it := AutostartItem{File: file, Kind: kind, When: []string{}, Notes: []Note{}}
	str := func(k string) string { s, _ := m[k].(string); return s }
	it.Label = str("Label")
	if it.Label == "" {
		it.Label = strings.TrimSuffix(filepath.Base(file), ".plist")
	}
	var args []string
	if l, ok := m["ProgramArguments"].([]any); ok {
		for _, a := range l {
			s, _ := a.(string)
			args = append(args, s)
		}
	}
	it.Program = str("Program")
	if it.Program == "" {
		it.Program = str("BundleProgram")
	}
	if it.Program == "" && len(args) > 0 {
		it.Program = args[0]
	}
	it.interp(args)
	it.Disabled, _ = m["Disabled"].(bool)
	it.Root = kind == "daemon" && (str("UserName") == "" || str("UserName") == "root")

	if on, _ := m["RunAtLoad"].(bool); on {
		it.When = append(it.When, map[string]string{"daemon": whenBoot, "agent": whenLogin}[kind])
	}
	switch v := m["KeepAlive"].(type) {
	case bool:
		if v {
			it.When = append(it.When, whenKeep)
		}
	case map[string]any:
		it.When = append(it.When, whenKeep)
	}
	if n, _ := m["StartInterval"].(int); n > 0 {
		it.Every = n
		it.When = append(it.When, whenEvery)
	}
	if m["StartCalendarInterval"] != nil {
		it.When = append(it.When, whenSchedule)
	}
	if m["WatchPaths"] != nil || m["QueueDirectories"] != nil {
		it.When = append(it.When, whenWatch)
	}
	if len(it.When) == 0 {
		it.When = append(it.When, whenDemand)
	}
	return it
}

// interp узнаёт, что запускает оболочка: файл или команду прямо в записи.
func (it *AutostartItem) interp(args []string) {
	if !reInterp.MatchString(filepath.Base(it.Program)) || len(args) < 2 {
		return
	}
	for i, a := range args[1:] {
		switch {
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsAny(a, "ce"):
			it.inline = strings.Join(args[i+2:], " ")
			return
		case strings.HasPrefix(a, "-") || strings.Contains(a, "=") || reInterp.MatchString(filepath.Base(a)):
		default:
			it.Script = a
			return
		}
	}
}

// target: файл, от которого зависит, что запустится.
func (it *AutostartItem) target() string {
	if it.Script != "" {
		return it.Script
	}
	return it.Program
}

var reFetch = regexp.MustCompile(`\b(curl|wget|base64|nc|osascript|eval)\b|/dev/tcp/`)

// notes собирает замечания. missing: файла нет. loose: файл может заменить
// программа без прав администратора.
func (it *AutostartItem) notes(missing, loose bool) {
	add := func(n ...Note) { it.Notes = append(it.Notes, n...) }
	if it.inline != "" {
		if reFetch.MatchString(it.inline) {
			add(Note{"bad", "Запись запускает команду, которая скачивает или скрывает код. Так часто закрепляются вредоносные программы. Откройте файл записи и проверьте, ваша ли она."})
		} else {
			add(Note{"info", "Команда записана прямо в автозапуске, отдельного файла программы нет."})
		}
	}
	if it.Program == "" {
		add(Note{"info", "Запись пустая: она ничего не запускает."})
		return
	}
	if missing {
		add(Note{"info", "Программы по этому пути уже нет: запись осталась от удалённой программы."})
		return
	}
	if it.Root && loose {
		add(Note{"warn", "Работает с правами администратора, но её файл можно заменить без пароля администратора."})
	}
	add(placeNotes(it.target(), it.Sign)...)
	if it.Script != "" {
		add(Note{"info", "Это скрипт: у него нет подписи, поэтому проверить автора нельзя."})
		return
	}
	add(signNotes(it.Sign)...)
}

func (it *AutostartItem) level() int {
	res := 3
	for _, n := range it.Notes {
		res = min(res, slices.Index([]string{"bad", "warn", "info"}, n.Level))
	}
	return res
}

func sortAutostart(items []AutostartItem) {
	slices.SortStableFunc(items, func(a, b AutostartItem) int {
		if a.Disabled != b.Disabled {
			if a.Disabled {
				return 1
			}
			return -1
		}
		if d := a.level() - b.level(); d != 0 {
			return d
		}
		return strings.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label))
	})
}

// ---------- cron ----------

var reCronVar = regexp.MustCompile(`^\s*[A-Za-z_][A-Za-z0-9_]*\s*=`)

func parseCron(out string) []AutostartItem {
	var res []AutostartItem
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || reCronVar.MatchString(line) {
			continue
		}
		f, skip := strings.Fields(line), 5
		if line[0] == '@' {
			skip = 1
		}
		if len(f) <= skip {
			continue
		}
		it := AutostartItem{Label: "cron: " + filepath.Base(f[skip]), Kind: "cron", Program: f[skip], When: []string{whenSchedule}, Notes: []Note{}}
		it.interp(f[skip:])
		if it.inline == "" && len(f) > skip+1 && it.Script == "" {
			it.inline = strings.Join(f[skip:], " ")
		}
		res = append(res, it)
	}
	return res
}

// parseDisabled разбирает launchctl print-disabled: метка -> выключена ли.
func parseDisabled(out string) map[string]bool {
	res := map[string]bool{}
	for line := range strings.Lines(out) {
		k, v, ok := strings.Cut(line, "=>")
		if ok {
			v = strings.TrimSpace(v)
			res[strings.Trim(strings.TrimSpace(k), `"`)] = v == "disabled" || v == "true"
		}
	}
	return res
}

// ---------- новое в автозапуске ----------

const autostartEvery = time.Minute

// autostartWatch сообщает о записях, которых раньше не было. Помнит всё, что
// видел: если папка на время не прочиталась, ложных тревог не будет.
type autostartWatch struct {
	ready bool
	seen  map[string]string // файл или метка -> что запускает
}

func (w *autostartWatch) check(now time.Time, items []AutostartItem) []store.Event {
	if w.seen == nil {
		w.seen = map[string]string{}
	}
	var res []store.Event
	for _, it := range items {
		key, what := it.File, it.target()+"\x00"+it.inline
		if key == "" {
			key = it.Kind
			what = it.Label + "\x00" + what
			key += what // у cron нет своего файла
		}
		old, known := w.seen[key]
		w.seen[key] = what
		if !w.ready || known && old == what {
			continue
		}
		title := "Новая программа в автозапуске"
		if known {
			title = "Запись автозапуска изменилась"
		}
		res = append(res, store.Event{Time: now, Kind: "autostart", Title: title, Text: fmt.Sprintf("%s · %s", it.Label, it.target())})
	}
	w.ready = w.ready || len(items) > 0
	return res
}

func readLimited(r io.Reader, n int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	if err == nil && int64(len(b)) > n {
		err = errors.New("файл слишком большой")
	}
	return b, err
}
