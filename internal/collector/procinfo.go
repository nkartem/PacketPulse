package collector

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Карточка процесса: где лежит программа, кто её подписал и кто запустил.
// Аргументы запуска не показываем: в них бывают пароли и ключи.

const (
	maxProcCards = 12
	maxHashFile  = 512 << 20
)

// ProcRef это процесс в цепочке запуска.
type ProcRef struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

// Note это замечание. Level: bad, warn или info.
type Note struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// ProcCard это сведения об одной программе. Процессы с одним файлом
// собраны вместе.
type ProcCard struct {
	PIDs      []int      `json:"pids"`
	Name      string     `json:"name"`
	Path      string     `json:"path,omitempty"`
	User      string     `json:"user"`
	Started   *time.Time `json:"started,omitempty"`
	Parents   []ProcRef  `json:"parents"` // от запустившего к самому первому
	Sign      Signature  `json:"sign"`
	SHA256    string     `json:"sha256,omitempty"`
	Autostart []string   `json:"autostart"` // какие записи автозапуска её запускают
	Notes     []Note     `json:"notes"`
}

// Signature это подпись программы. Kind: apple, store, developer, adhoc, other,
// none или пусто (узнать не удалось).
type Signature struct {
	Kind      string `json:"kind"`
	ID        string `json:"id,omitempty"`
	Team      string `json:"team,omitempty"` // кто подписал
	Notarized bool   `json:"notarized,omitempty"`
	Broken    bool   `json:"broken,omitempty"` // код не совпадает с подписью

	exe string // путь, который назвал codesign
}

const (
	signApple = "apple"
	signStore = "store"
	signDev   = "developer"
	signAdhoc = "adhoc"
	signOther = "other"
	signNone  = "none"
	devIDPref = "Developer ID Application: "
	storeAuth = "Apple Mac OS Application Signing"
)

// signRules: чему должна отвечать подпись, чтобы верить её виду. Имена в выводе
// codesign пишет тот, кто подписал: свой сертификат можно назвать как угодно.
// Поэтому вид подтверждает сама macOS по цепочке сертификатов.
var signRules = map[string]string{
	signApple: "anchor apple",
	signStore: "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists",
	signDev:   "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
}

// Код выхода codesign -v. Тексту не верим: в нём есть путь, а его выбирает
// сама программа.
const (
	codesignOK      = 0
	codesignBad     = 1 // подпись испорчена или файл не прочитался
	codesignNotRule = 3 // подпись цела, но не та, за которую себя выдаёт
)

// confirm уточняет подпись по коду выхода codesign -v, -1: не дождались.
func (s *Signature) confirm(code int, out string) {
	if code == codesignOK {
		return
	}
	s.Kind, s.Team, s.Notarized = "", "", false // не проверено: не выдаём за проверенное
	switch {
	case code == codesignNotRule:
		s.Kind = signOther
	case code == codesignBad && signatureBroken(out):
		s.Kind, s.Broken = signOther, true
	}
}

// signatureBroken отличает испорченную подпись от «не удалось посмотреть»:
// процесс закрылся или на него нет прав.
func signatureBroken(out string) bool {
	return strings.Contains(out, "invalid") || strings.Contains(out, "altered") || strings.Contains(out, "modified")
}

// parseCodesign разбирает вывод codesign -dvv. Вид подписи здесь только со слов
// подписавшего, его ещё надо подтвердить: confirm.
func parseCodesign(out string) Signature {
	var s Signature
	first, platform := "", false
	for line := range strings.Lines(out) {
		// Раньше разбора по «=»: этот знак бывает и в пути.
		if strings.HasSuffix(strings.TrimSpace(line), ": code object is not signed at all") {
			return Signature{Kind: signNone}
		}
	}
	seen := map[string]bool{}
	for line := range strings.Lines(out) {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if k == "Executable" || k == "Identifier" {
			if seen[k] { // перевод строки в пути подделывает вывод
				return Signature{}
			}
			seen[k] = true
		}
		switch k {
		case "Executable":
			s.exe = v
		case "Identifier":
			s.ID = v
		case "Platform identifier":
			platform = true
		case "Signature":
			if v == "adhoc" {
				s.Kind = signAdhoc
			}
		case "Authority":
			first = cmp.Or(first, v)
		case "Notarization Ticket":
			s.Notarized = v == "stapled"
		}
	}
	switch {
	case s.Kind != "":
	case platform || first == "Software Signing" || first == "macOS Software Signing":
		s.Kind = signApple
	case first == storeAuth:
		s.Kind = signStore
	case strings.HasPrefix(first, devIDPref):
		s.Kind, s.Team = signDev, strings.TrimPrefix(first, devIDPref)
	case first != "":
		s.Kind, s.Team = signOther, first
	}
	return s
}

// psRow это строка ps -axo pid=,ppid=,user=,lstart=,comm=.
type psRow struct {
	pid, ppid int
	user      string
	started   time.Time
	path      string
}

var rePS = regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+\s+\S+\s+\d+\s+[\d:]+\s+\d+)\s+(.+?)\s*$`)

func parsePS(out string) map[int]psRow {
	res := map[int]psRow{}
	for line := range strings.Lines(out) {
		m := rePS.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		r := psRow{user: m[3], path: m[5]}
		r.pid, _ = strconv.Atoi(m[1])
		r.ppid, _ = strconv.Atoi(m[2])
		r.started, _ = time.ParseInLocation("Mon Jan 2 15:04:05 2006", strings.Join(strings.Fields(m[4]), " "), time.Local)
		res[r.pid] = r
	}
	return res
}

// parentsOf поднимается к первому процессу. Предел нужен, если ps застал
// процессы посреди смены и получилось кольцо.
func parentsOf(all map[int]psRow, pid int) []ProcRef {
	res := []ProcRef{}
	for p := all[pid].ppid; p > 0 && len(res) < 16; p = all[p].ppid {
		r, ok := all[p]
		if !ok {
			break
		}
		res = append(res, ProcRef{p, filepath.Base(r.path), r.path})
	}
	return res
}

// ownClone: Chrome и похожие браузеры работают из своей временной копии, чтобы
// обновление не портило подпись. Показываем тогда настоящее место.
func ownClone(path string, s Signature) bool {
	return s.Kind == signDev && filepath.IsAbs(path) && strings.Contains(s.exe, ".code_sign_clone/") && filepath.Base(path) == filepath.Base(s.exe)
}

var tempDirs = []string{"/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/var/folders/", "/private/var/folders/", "/Users/Shared/"}

// placeNotes: в необычной ли папке лежит программа.
func placeNotes(path string, s Signature) []Note {
	own := s.Kind == signNone || s.Kind == signAdhoc || s.Kind == ""
	switch {
	case strings.Contains(path, "/AppTranslocation/"):
		return []Note{{"info", "macOS запустила программу из временной копии: её открыли прямо из загрузок. Перенесите программу в папку «Программы»."}}
	case slices.ContainsFunc(tempDirs, func(d string) bool { return strings.HasPrefix(path, d) }):
		return []Note{{"warn", "Программа лежит во временной или общей папке. Обычные программы так не ставят, а вредоносные часто."}}
	case strings.Contains(path, "/Downloads/"):
		return []Note{{"info", "Программа запущена прямо из папки загрузок."}}
	case own && strings.Contains(filepath.Dir(path), "/."):
		return []Note{{"info", "Программа лежит в скрытой папке. Так делают инструменты разработчиков, но так прячутся и вредоносные."}}
	}
	return nil
}

func signNotes(s Signature) []Note {
	switch {
	case s.Broken:
		return []Note{{"warn", "Программа не совпадает со своей подписью. Чаще всего её обновили, пока она работала: перезапустите её. Если замечание осталось, переустановите программу с сайта разработчика."}}
	case s.Kind == signNone:
		return []Note{{"warn", "У программы нет подписи: кто её сделал, проверить нельзя."}}
	case s.Kind == signAdhoc:
		return []Note{{"info", "Подпись без имени разработчика. Так бывает у программ, собранных на этом Mac или установленных через Homebrew."}}
	}
	return nil
}

// fileHash считает SHA-256 обычного файла. Пусто: не вышло или файл слишком большой.
func fileHash(path string) string {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxHashFile {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashFile)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// bundleOf возвращает путь приложения верхнего уровня, если файл внутри него.
func bundleOf(path string) string {
	if i := strings.Index(path, ".app/"); i >= 0 {
		return path[:i+4]
	}
	return ""
}

// startedBy: какие записи автозапуска запускают эту программу.
func startedBy(path string, items []AutostartItem) []string {
	res := []string{}
	app := bundleOf(path)
	for _, it := range items {
		for _, p := range []string{it.Program, it.Script} {
			if p != "" && (p == path || app != "" && bundleOf(p) == app) && !it.Disabled {
				res = append(res, it.Label)
				break
			}
		}
	}
	return res
}
