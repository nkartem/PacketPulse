package collector

import (
	"cmp"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	processesSupported   = true
	connectionsSupported = true

	ownersEvery = 10 * time.Second // полный обход /proc
	ownersGap   = time.Second      // чаще не обходим, даже если появились новые сокеты
	socksFresh  = 250 * time.Millisecond

	// Сокет ядра или программы, в которую агенту без root нельзя заглянуть.
	unknownApp = "Неизвестная программа"
)

// sockTracker помнит, чьи это сокеты, и складывает их трафик по процессам.
// Замеры программ и соединений берут данные отсюда, поэтому короткое
// соединение попадает в счёт, даже если его застал только один из них.
type sockTracker struct {
	mu     sync.Mutex
	at     time.Time // последний опрос ядра
	conns  []Connection
	owners map[uint32]int // inode сокета -> PID, 0: хозяин не найден
	scan   time.Time
	socks  map[uint64]*sockMemo
	procs  map[int]*processCounters
	starts map[int]uint64 // когда запущен процесс: PID может достаться другому
	addrs  map[netip.Addr]string
	links  map[int]string
}

type sockMemo struct {
	pid     int
	in, out uint64
	pi, po  uint64
	round   time.Time
}

var socks0 = &sockTracker{socks: map[uint64]*sockMemo{}, procs: map[int]*processCounters{}, starts: map[int]uint64{}}

// readProcessCounters возвращает трафик TCP по процессам. Счётчик не
// уменьшается, когда соединение закрылось.
func readProcessCounters() ([]processCounters, error) { return socks0.counters() }

func readAllConnections() ([]Connection, error) { return socks0.connections(nil) }

// readConnections возвращает соединения процесса.
func readConnections(pid int) ([]Connection, error) { return socks0.connections(&pid) }

func (t *sockTracker) counters() ([]processCounters, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.update(time.Now()); err != nil {
		return nil, err
	}
	res := make([]processCounters, 0, len(t.procs))
	for _, p := range t.procs {
		res = append(res, *p)
	}
	return res, nil
}

func (t *sockTracker) connections(pid *int) ([]Connection, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.update(time.Now()); err != nil {
		return nil, err
	}
	res := make([]Connection, 0, len(t.conns)) // копия: вызывающий дописывает свои поля
	for _, c := range t.conns {
		if pid == nil || c.PID == *pid {
			res = append(res, c)
		}
	}
	return res, nil
}

func (t *sockTracker) update(now time.Time) error {
	if now.Sub(t.at) < socksFresh {
		return nil
	}
	socks, err := readSockets()
	if err != nil {
		return err
	}
	fresh := slices.ContainsFunc(socks, func(s diagSock) bool { _, ok := t.owners[s.inode]; return s.inode != 0 && !ok })
	if age := now.Sub(t.scan); age >= ownersEvery || fresh && age >= ownersGap {
		t.scan = now
		t.findOwners(socks, readSocketOwners("/proc"))
		t.addrs, t.links = ownAddrs(), linkNames()
	}
	t.at = now
	t.count(now, socks)
	return nil
}

// findOwners обновляет хозяев сокетов и имена их программ.
func (t *sockTracker) findOwners(socks []diagSock, owners map[uint32]int) {
	t.owners = make(map[uint32]int, len(socks))
	for _, s := range socks {
		if s.inode != 0 {
			t.owners[s.inode] = owners[s.inode]
		}
	}
	for pid := range t.procs {
		if start := procStart(pid); pid != 0 && start != t.starts[pid] {
			delete(t.procs, pid) // программа закрылась
			delete(t.starts, pid)
		}
	}
	for _, pid := range t.owners {
		t.name(pid)
	}
}

func (t *sockTracker) name(pid int) {
	p := t.procs[pid]
	if p == nil {
		p = &processCounters{PID: pid}
		t.procs[pid], t.starts[pid] = p, procStart(pid)
	}
	p.Name, p.Path = procName(pid)
	p.App = p.Name
}

// count складывает прирост и собирает список соединений.
func (t *sockTracker) count(now time.Time, socks []diagSock) {
	t.conns = t.conns[:0]
	for _, s := range socks {
		m := t.socks[s.cookie]
		pid, known := t.owners[s.inode]
		switch {
		case s.inode == 0 && m != nil:
			pid = m.pid // программа закрыла сокет, ядро досылает остаток
		case s.inode != 0 && !known:
			continue // хозяина узнаем при следующем обходе, байты никуда не денутся
		}
		if t.procs[pid] == nil {
			if s.inode == 0 {
				pid = 0
			}
			t.name(pid)
		}
		p := t.procs[pid]
		if m == nil {
			m = &sockMemo{}
			t.socks[s.cookie] = m
		}
		p.BytesIn += delta(s.in, m.in)
		p.BytesOut += delta(s.out, m.out)
		p.PacketsIn += delta(s.pktIn, m.pi)
		p.PacketsOut += delta(s.pktOut, m.po)
		*m = sockMemo{pid: pid, in: s.in, out: s.out, pi: s.pktIn, po: s.pktOut, round: now}
		t.conns = append(t.conns, Connection{PID: pid, Process: p.Name, App: p.App, path: p.Path, Proto: s.proto,
			LocalAddr: s.local.Addr().String(), LocalPort: portNum(s.local.Port()),
			RemoteAddr: s.remote.Addr().String(), RemotePort: portNum(s.remote.Port()),
			Interface: t.iface(s), State: s.state, BytesIn: s.in, BytesOut: s.out,
			PacketsIn: s.pktIn, PacketsOut: s.pktOut, RTTms: s.rttMs})
	}
	for k, m := range t.socks {
		if m.round != now {
			delete(t.socks, k)
		}
	}
}

// iface: через какую карту идёт соединение. Обмен со своим же адресом
// остаётся внутри компьютера.
func (t *sockTracker) iface(s diagSock) string {
	_, own := t.addrs[s.remote.Addr()]
	if own || s.remote.Addr().IsLoopback() || s.local.Addr().IsLoopback() {
		return "lo"
	}
	return cmp.Or(t.links[s.ifindex], t.addrs[s.local.Addr()])
}

func linkNames() map[int]string {
	res := map[int]string{}
	ifaces, _ := net.Interfaces()
	for _, it := range ifaces {
		res[it.Index] = it.Name
	}
	return res
}

// ---------- /proc ----------

// readSocketOwners обходит открытые файлы процессов: ссылка на сокет выглядит
// как «socket:[12345]». Если сокет держат несколько процессов, берём меньший
// PID: ответ не должен прыгать от замера к замеру.
func readSocketOwners(proc string) map[uint32]int {
	res := map[uint32]int{}
	for _, pid := range allPIDs(proc) {
		dir := filepath.Join(proc, strconv.Itoa(pid), "fd")
		d, err := os.Open(dir)
		if err != nil {
			continue // уже закрылся или чужой, а мы не root
		}
		names, _ := d.Readdirnames(-1)
		d.Close()
		for _, n := range names {
			link, err := os.Readlink(dir + "/" + n)
			if err != nil {
				continue
			}
			if inode, ok := socketInode(link); ok {
				if old, dup := res[inode]; !dup || pid < old {
					res[inode] = pid
				}
			}
		}
	}
	return res
}

func socketInode(link string) (uint32, bool) {
	s, ok := strings.CutPrefix(link, "socket:[")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(s, "]"), 10, 32)
	return uint32(n), err == nil && n != 0
}

func allPIDs(proc string) []int {
	d, err := os.Open(proc)
	if err != nil {
		return nil
	}
	defer d.Close()
	names, _ := d.Readdirnames(-1)
	var res []int
	for _, n := range names {
		if pid, err := strconv.Atoi(n); err == nil && pid > 0 {
			res = append(res, pid)
		}
	}
	return res
}

// procStat это нужное из /proc/<pid>/stat.
type procStat struct {
	comm  string
	ppid  int
	start uint64 // в тиках с загрузки системы
}

// parseProcStat: имя программа выбирает сама, в нём бывают скобки и пробелы,
// поэтому остальные поля считаем после последней скобки.
func parseProcStat(s string) (p procStat, ok bool) {
	i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if i < 0 || j < i {
		return p, false
	}
	f := strings.Fields(s[j+1:])
	if len(f) < 20 {
		return p, false
	}
	p.comm = s[i+1 : j]
	var err1, err2 error
	p.ppid, err1 = strconv.Atoi(f[1])
	p.start, err2 = strconv.ParseUint(f[19], 10, 64)
	return p, errors.Join(err1, err2) == nil
}

func readProcStat(pid int) (procStat, bool) {
	b, err := os.ReadFile(procPath(pid, "stat"))
	if err != nil {
		return procStat{}, false
	}
	return parseProcStat(string(b))
}

func procStart(pid int) uint64 {
	p, _ := readProcStat(pid)
	return p.start
}

func procPath(pid int, name string) string { return "/proc/" + strconv.Itoa(pid) + "/" + name }

// procName возвращает имя программы и её файл. Имя из файла надёжнее: другое
// программа может выбрать себе сама. Без root чужой файл не узнать.
func procName(pid int) (name, path string) {
	if pid == 0 {
		return unknownApp, ""
	}
	if path = pidPath(pid); path != "" {
		return filepath.Base(path), path
	}
	p, _ := readProcStat(pid)
	return cmp.Or(p.comm, unknownApp), ""
}

const deletedExe = " (deleted)" // так ядро помечает файл, который удалили или обновили

// pidPath: какой файл выполняет процесс, со слов ядра.
func pidPath(pid int) string {
	if pid <= 0 {
		return ""
	}
	path, _ := os.Readlink(procPath(pid, "exe"))
	return strings.TrimSuffix(path, deletedExe)
}

// sameCode: процесс pid выполняет тот же файл, что и агент.
func sameCode(pid int) bool {
	if pid <= 0 {
		return false
	}
	own, err1 := os.Stat("/proc/self/exe")
	other, err2 := os.Stat(procPath(pid, "exe"))
	return errors.Join(err1, err2) == nil && other.Mode()&fs.ModeType == 0 && os.SameFile(own, other)
}
