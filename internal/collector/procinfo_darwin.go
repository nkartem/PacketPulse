//go:build darwin

package collector

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

const autostartSupported = true

// codesign смотрит и проверяет подпись. target: путь к файлу или PID.
func codesign(ctx context.Context, target string) Signature {
	if strings.ContainsFunc(target, unicode.IsControl) {
		return Signature{}
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(dctx, "/usr/bin/codesign", "-dvv", "--", target).CombinedOutput()
	s := parseCodesign(string(out))
	if s.Kind == "" || s.Kind == signNone {
		return s
	}
	args := []string{"-v"}
	if rule := signRules[s.Kind]; rule != "" {
		args = append(args, "-R="+rule)
	}
	code, text := codesignRun(ctx, append(args, "--", target)...)
	s.confirm(code, text)
	if s.Notarized { // это тоже только слова из вывода
		code, _ = codesignRun(ctx, "-v", "-R=notarized", "--", target)
		s.Notarized = code == codesignOK
	}
	return s
}

func codesignRun(ctx context.Context, args ...string) (code int, out string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/usr/bin/codesign", args...).CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return codesignOK, string(b)
	case ctx.Err() == nil && errors.As(err, &exit):
		return exit.ExitCode(), string(b)
	}
	return -1, string(b)
}

// psAll возвращает все процессы.
func psAll(ctx context.Context) (map[int]psRow, error) {
	cmd := exec.CommandContext(ctx, "/bin/ps", "-axo", "pid=,ppid=,user=,lstart=,comm=")
	cmd.Env = append(os.Environ(), "LC_ALL=C") // иначе дата на языке системы
	out, err := cmd.Output()
	return parsePS(string(out)), err
}

// Processes собирает карточки программ с этими PID.
func (c *Collector) Processes(ctx context.Context, pids []int) ([]ProcCard, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	all, err := psAll(ctx)
	if err != nil {
		return nil, err
	}
	cards := []*ProcCard{}
	for _, pid := range pids {
		r, ok := all[pid]
		if !ok {
			continue
		}
		if i := slices.IndexFunc(cards, func(p *ProcCard) bool { return p.Path == r.path && p.User == r.user }); i >= 0 {
			cards[i].PIDs = append(cards[i].PIDs, pid)
			continue
		}
		if len(cards) == maxProcCards {
			continue
		}
		p := &ProcCard{PIDs: []int{pid}, Name: filepath.Base(r.path), Path: r.path, User: r.user, Parents: parentsOf(all, pid), Notes: []Note{}}
		if !r.started.IsZero() {
			p.Started = &r.started
		}
		cards = append(cards, p)
	}
	items, _ := readAutostart(ctx)
	var wg sync.WaitGroup
	for _, p := range cards {
		wg.Go(func() {
			pid := strconv.Itoa(p.PIDs[0])
			p.Sign = codesign(ctx, pid)
			// ps показывает имя, которое программа могла выбрать сама, поэтому
			// путь берём у codesign.
			if p.Sign.exe != "" && !ownClone(p.Path, p.Sign) {
				p.Path = p.Sign.exe
				p.Name = filepath.Base(p.Path)
			} else if path := pidPath(p.PIDs[0]); p.Sign.exe == "" && path != "" {
				p.Path, p.Name = path, filepath.Base(path) // без подписи путь знает только ядро
			}
			if !filepath.IsAbs(p.Path) {
				p.Path = ""
			}
			if p.Path != "" {
				p.SHA256 = fileHash(p.Path)
			}
			p.Autostart = startedBy(p.Path, items)
			p.Notes = append(append(p.Notes, signNotes(p.Sign)...), placeNotes(p.Path, p.Sign)...)
		})
	}
	wg.Wait()
	res := make([]ProcCard, len(cards))
	for i, p := range cards {
		res[i] = *p
	}
	return res, ctx.Err()
}

// fileCard описывает программу, которая уже закрылась, по её файлу.
func fileCard(ctx context.Context, path string) (ProcCard, bool) {
	if st, err := os.Stat(path); !filepath.IsAbs(path) || err != nil || !st.Mode().IsRegular() {
		return ProcCard{}, false
	}
	p := ProcCard{PIDs: []int{}, Name: filepath.Base(path), Path: path, Parents: []ProcRef{}, SHA256: fileHash(path)}
	p.Sign = codesign(ctx, path)
	items, _ := readAutostart(ctx)
	p.Autostart = startedBy(path, items)
	p.Notes = append(append([]Note{}, signNotes(p.Sign)...), placeNotes(path, p.Sign)...)
	return p, true
}

// ---------- автозапуск ----------

func launchDirs() map[string]string {
	res := map[string]string{"/Library/LaunchDaemons": "daemon", "/Library/LaunchAgents": "agent"}
	// Чужие домашние папки без прав администратора просто не прочитаются.
	users, _ := filepath.Glob("/Users/*/Library/LaunchAgents")
	for _, d := range users {
		res[d] = "agent"
	}
	return res
}

func readPlist(ctx context.Context, path string) (map[string]any, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("не файл")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := readLimited(f, 1<<20)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(b, []byte("bplist")) {
		cmd := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", "-")
		cmd.Stdin = bytes.NewReader(b)
		if b, err = cmd.Output(); err != nil {
			return nil, err
		}
	}
	return parsePlist(b)
}

// readAutostart читает записи без проверки подписей: это быстро.
func readAutostart(ctx context.Context) (items []AutostartItem, failed []string) {
	for dir, kind := range launchDirs() {
		files, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range files {
			path := filepath.Join(dir, e.Name())
			if !strings.HasSuffix(path, ".plist") {
				continue
			}
			m, err := readPlist(ctx, path)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					failed = append(failed, path)
				}
				continue
			}
			items = append(items, launchItem(path, kind, m))
		}
	}
	args := []string{"-l"}
	uid := strconv.Itoa(os.Getuid())
	if su := os.Getenv("SUDO_USER"); su != "" && os.Geteuid() == 0 {
		args = append(args, "-u", su)
		uid = os.Getenv("SUDO_UID")
	}
	if out, err := run(ctx, "/usr/bin/crontab", args...); err == nil {
		items = append(items, parseCron(out)...)
	}
	// Выключенное в настройках launchd помнит отдельно от файла.
	for kind, domain := range map[string]string{"daemon": "system", "agent": "gui/" + uid} {
		out, err := run(ctx, "/bin/launchctl", "print-disabled", domain)
		if err != nil {
			continue
		}
		off := parseDisabled(out)
		for i := range items {
			if v, ok := off[items[i].Label]; ok && items[i].Kind == kind {
				items[i].Disabled = v
			}
		}
	}
	return items, failed
}

// Autostart возвращает записи с подписями и замечаниями.
func (c *Collector) Autostart(ctx context.Context) AutostartInfo {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	items, failed := readAutostart(ctx)
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range items {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			it := &items[i]
			missing, loose := false, false
			if t := it.target(); filepath.IsAbs(t) {
				st, err := os.Stat(t)
				missing = errors.Is(err, fs.ErrNotExist)
				loose = err == nil && replaceable(t, st)
			}
			if !missing && filepath.IsAbs(it.Program) {
				it.Sign = codesign(ctx, it.Program)
			}
			it.notes(missing, loose)
		})
	}
	wg.Wait()
	sortAutostart(items)
	if items == nil {
		items = []AutostartItem{}
	}
	slices.Sort(failed)
	return AutostartInfo{Supported: true, Items: items, Failed: append([]string{}, failed...)}
}

// replaceable: файл или его папку может изменить не администратор.
func replaceable(path string, st os.FileInfo) bool {
	open := func(st os.FileInfo) bool {
		s, ok := st.Sys().(*syscall.Stat_t)
		return ok && (s.Uid != 0 || st.Mode().Perm()&0o002 != 0)
	}
	dir, err := os.Stat(filepath.Dir(path))
	return open(st) || err == nil && open(dir)
}
