package collector

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Processes собирает карточки программ с этими PID. Подписей у программ в
// Linux нет: показываем файл, его SHA-256 и кто запустил.
func (c *Collector) Processes(ctx context.Context, pids []int) ([]ProcCard, error) {
	all, users, boot := map[int]psRow{}, readUsers(), bootTime()
	for _, pid := range allPIDs("/proc") {
		if r, ok := readPSRow(pid, users, boot); ok {
			all[pid] = r
		}
	}
	cards := []*ProcCard{}
	for _, pid := range pids {
		r, ok := all[pid]
		if !ok {
			continue
		}
		if i := slices.IndexFunc(cards, func(p *ProcCard) bool {
			return p.Path == pidPath(pid) && p.Name == filepath.Base(r.path) && p.User == r.user
		}); i >= 0 {
			cards[i].PIDs = append(cards[i].PIDs, pid)
			continue
		}
		if len(cards) == maxProcCards {
			continue
		}
		p := &ProcCard{PIDs: []int{pid}, Name: filepath.Base(r.path), Path: pidPath(pid), User: r.user,
			Parents: parentsOf(all, pid), Sign: Signature{Kind: signNA}, Autostart: []string{}, Notes: []Note{}}
		if !r.started.IsZero() {
			p.Started = &r.started
		}
		cards = append(cards, p)
	}
	var wg sync.WaitGroup
	for _, p := range cards {
		wg.Go(func() {
			exe := procPath(p.PIDs[0], "exe")
			if link, _ := os.Readlink(exe); strings.HasSuffix(link, deletedExe) {
				p.Notes = append(p.Notes, Note{"info", "Файл программы удалили или заменили, пока она работала. Чаще всего это обновление: перезапустите программу."})
			}
			// Через /proc, а не по пути: из контейнера файлов компьютера не видно.
			p.SHA256 = fileHash(exe)
			p.Notes = append(p.Notes, placeNotes(p.Path, p.Sign)...)
		})
	}
	wg.Wait()
	res := make([]ProcCard, len(cards))
	for i, p := range cards {
		res[i] = *p
	}
	return res, ctx.Err()
}

// fileCard: карточку закрытой программы по её файлу пока не собираем: агент в
// контейнере нашёл бы по этому пути свой файл, а не файл компьютера.
func fileCard(context.Context, string) (ProcCard, bool) { return ProcCard{}, false }

func readPSRow(pid int, users map[string]string, boot time.Time) (psRow, bool) {
	st, ok := readProcStat(pid)
	if !ok {
		return psRow{}, false
	}
	r := psRow{pid: pid, ppid: st.ppid, path: pidPath(pid)}
	if r.path == "" {
		r.path = st.comm
	}
	if !boot.IsZero() {
		r.started = boot.Add(time.Duration(st.start) * time.Second / 100) // USER_HZ всегда 100
	}
	b, _ := os.ReadFile(procPath(pid, "status"))
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(v); len(f) > 1 {
				r.user = f[1] // действующий пользователь
			}
		}
	}
	if name := users[r.user]; name != "" {
		r.user = name
	}
	return r, true
}

func bootTime() time.Time {
	b, _ := os.ReadFile("/proc/stat")
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

// readUsers: имена пользователей. Агент в контейнере берёт список компьютера
// через корень первого процесса, а не свой.
func readUsers() map[string]string {
	b, err := os.ReadFile("/proc/1/root/etc/passwd")
	if err != nil {
		b, _ = os.ReadFile("/etc/passwd")
	}
	return parsePasswd(string(b))
}

func parsePasswd(s string) map[string]string {
	res := map[string]string{}
	for line := range strings.Lines(s) {
		if f := strings.Split(line, ":"); len(f) >= 3 && res[f[2]] == "" {
			res[f[2]] = f[0]
		}
	}
	return res
}
