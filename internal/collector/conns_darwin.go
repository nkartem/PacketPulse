//go:build darwin

package collector

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const connectionsSupported = true

// readConnections возвращает соединения процесса через nettop -p <pid>.
func readConnections(pid int) ([]Connection, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := run(ctx, "/usr/bin/nettop", "-L", "1", "-x", "-n", "-p", strconv.Itoa(pid),
		"-J", "interface,state,bytes_in,bytes_out,packets_in,packets_out,rtt_avg")
	if err != nil {
		return nil, fmt.Errorf("nettop: %w", err)
	}
	return parseNettopConns([]byte(out))
}

// readAllConnections возвращает соединения всех процессов одним вызовом.
func readAllConnections() ([]Connection, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Колонка interface делает nettop в четыре раза тяжелее, а карта у
	// соединения не меняется: спрашиваем её раз в ifaceEvery.
	now := time.Now()
	full := connIfaces.stale(now)
	cols := "state,bytes_in,bytes_out,packets_in,packets_out"
	if full {
		cols = "interface," + cols
	}
	out, err := run(ctx, "/usr/bin/nettop", "-L", "1", "-x", "-n", "-J", cols)
	if err != nil {
		return nil, fmt.Errorf("nettop: %w", err)
	}
	conns, err := parseNettopConns([]byte(out))
	if err != nil {
		return nil, err
	}
	if full {
		connIfaces.learn(now, conns, ownAddrs())
	} else {
		connIfaces.fill(conns)
	}
	nameProcesses(ctx, conns)
	return conns, nil
}

const ifaceEvery = 10 * time.Second

// ifaceMemo помнит, через какую карту идёт соединение.
type ifaceMemo struct {
	mu    sync.Mutex
	at    time.Time
	conns map[string]string
	addrs map[netip.Addr]string // свой адрес -> карта
}

var connIfaces ifaceMemo

func ifaceKey(c *Connection) string {
	return strconv.Itoa(c.PID) + "|" + c.Proto + "|" + c.LocalAddr + "|" + c.LocalPort + "|" + c.RemoteAddr + "|" + c.RemotePort
}

func (m *ifaceMemo) stale(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conns == nil || now.Sub(m.at) >= ifaceEvery
}

func (m *ifaceMemo) learn(now time.Time, conns []Connection, addrs map[netip.Addr]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.at, m.addrs, m.conns = now, addrs, make(map[string]string, len(conns))
	for i := range conns {
		m.conns[ifaceKey(&conns[i])] = conns[i].Interface
	}
}

// fill подставляет карту: у знакомого соединения прежнюю, у нового по его
// адресу. Обмен со своим же адресом идёт внутри Mac, через lo0.
func (m *ifaceMemo) fill(conns []Connection) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range conns {
		c := &conns[i]
		if name, ok := m.conns[ifaceKey(c)]; ok {
			c.Interface = name
			continue
		}
		local, _ := netip.ParseAddr(stripZone(c.LocalAddr))
		remote, _ := netip.ParseAddr(stripZone(c.RemoteAddr))
		if _, own := m.addrs[remote.Unmap()]; own || local.IsLoopback() || remote.IsLoopback() {
			c.Interface = "lo0"
		} else if _, zone, ok := strings.Cut(c.LocalAddr, "%"); ok {
			c.Interface = zone
		} else {
			c.Interface = m.addrs[local.Unmap()]
		}
	}
}

// ownAddrs: адреса этого Mac и карты, на которых они стоят.
func ownAddrs() map[netip.Addr]string {
	res := map[netip.Addr]string{}
	ifaces, _ := net.Interfaces()
	for _, it := range ifaces {
		addrs, _ := it.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLinkLocalUnicast() {
				res[p.Addr().Unmap()] = it.Name
			}
		}
	}
	return res
}

// nameCache помнит полные имена процессов, чтобы не запускать ps на каждый замер.
type nameCache struct {
	mu sync.Mutex
	m  map[procID]procName
}

// У замера соединений и у замера программ свой список процессов, поэтому и
// память отдельная: иначе они забывали бы процессы друг друга.
var connNames, countNames nameCache

// В ключе есть имя от nettop: PID может достаться другой программе.
type procID struct {
	pid   int
	short string
}

// path со слов ядра, name, app и comm из ps: их программа могла выбрать сама.
type procName struct{ name, app, path, comm string }

// of возвращает имена процессов ids.
func (p *nameCache) of(ctx context.Context, ids []procID) map[procID]procName {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !slices.ContainsFunc(ids, func(id procID) bool { _, ok := p.m[id]; return !ok }) {
		return p.m
	}
	// Появился новый процесс: перечитываем всех, закрытые забываются.
	paths := readProcessPaths(ctx)
	m := make(map[procID]procName, len(ids)) // прежний словарь ещё может читать другой замер
	for _, id := range ids {
		n := procName{name: id.short, app: id.short, path: pidPath(id.pid)}
		if path, ok := paths[id.pid]; ok {
			n.comm, n.name = path, filepath.Base(path)
			n.app = cmp.Or(appName(path), n.name)
		}
		m[id] = n
	}
	p.m = m
	return m
}

func nameProcesses(ctx context.Context, conns []Connection) {
	ids := make([]procID, len(conns))
	for i, c := range conns {
		ids[i] = procID{c.PID, c.Process}
	}
	names := connNames.of(ctx, ids)
	for i, id := range ids {
		n := names[id]
		conns[i].Process, conns[i].App, conns[i].path = n.name, n.app, n.path
	}
}

func parseNettopConns(raw []byte) ([]Connection, error) {
	records := nettopRows(raw)
	if len(records) == 0 {
		return nil, nil
	}
	col := map[string]int{}
	for i, h := range records[0] {
		col[strings.TrimSpace(h)] = i
	}
	str := func(rec []string, k string) string {
		if i, ok := col[k]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	num := func(rec []string, k string) uint64 {
		v, _ := strconv.ParseUint(str(rec, k), 10, 64)
		return v
	}

	var out []Connection
	var proc string
	var pid int
	for _, rec := range records[1:] {
		if len(rec) == 0 || rec[0] == "" {
			continue
		}
		name := rec[0]
		c, ok := parseTuple(name)
		if !ok {
			// Строка процесса: "Google Chrome H.1166"
			// Не разобрали: соединения ниже не должны достаться прошлой программе.
			proc, pid = "", 0
			if dot := strings.LastIndex(name, "."); dot >= 0 {
				if n, err := strconv.Atoi(name[dot+1:]); err == nil {
					proc, pid = name[:dot], n
				}
			}
			continue
		}
		c.PID, c.Process = pid, proc
		c.Interface, c.State = str(rec, "interface"), str(rec, "state")
		c.BytesIn, c.BytesOut = num(rec, "bytes_in"), num(rec, "bytes_out")
		c.PacketsIn, c.PacketsOut = num(rec, "packets_in"), num(rec, "packets_out")
		if rtt := strings.TrimSuffix(str(rec, "rtt_avg"), " ms"); rtt != "" {
			c.RTTms, _ = strconv.ParseFloat(rtt, 64)
		}
		// Пустые сокеты без адреса и без трафика ничего не говорят.
		if c.RemoteAddr == "*" && c.BytesIn == 0 && c.BytesOut == 0 {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// nettop пишет IPv4 как "1.2.3.4:443", а IPv6 как "fe80::1%en0.443".
func splitHostPort(s string, v6 bool) (host, port string) {
	sep := ":"
	if v6 {
		sep = "."
	}
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

// parseTuple разбирает «tcp4 адрес:порт<->адрес:порт». Проверяет строго:
// программа может назваться похоже, и её строка не должна сойти за соединение.
func parseTuple(s string) (c Connection, ok bool) {
	proto, tuple, _ := strings.Cut(s, " ")
	local, remote, found := strings.Cut(tuple, "<->")
	if !found || !slices.Contains([]string{"tcp4", "tcp6", "udp4", "udp6", "quic4", "quic6"}, proto) {
		return c, false
	}
	v6 := strings.HasSuffix(proto, "6")
	c.Proto = proto
	c.LocalAddr, c.LocalPort = splitHostPort(local, v6)
	c.RemoteAddr, c.RemotePort = splitHostPort(remote, v6)
	// В IPv6 порт стоит после точки, как и PID после имени: «udp6 *.*<->*.123»
	// это программа с таким именем. У настоящих строк адрес есть с обеих сторон
	// или справа «*.*». Имя подлиннее nettop обрезает, полный адрес в него не влезет.
	if v6 && (c.RemoteAddr == "*") != (c.RemotePort == "*") || v6 && c.RemoteAddr != "*" && (unset(c.LocalAddr) || unset(c.RemoteAddr)) {
		return c, false
	}
	return c, validEnd(c.LocalAddr, c.LocalPort) && validEnd(c.RemoteAddr, c.RemotePort)
}

func unset(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err != nil || a.IsUnspecified()
}

func validEnd(addr, port string) bool {
	if _, err := strconv.ParseUint(port, 10, 16); err != nil && port != "*" {
		return false
	}
	_, err := netip.ParseAddr(addr)
	return err == nil || addr == "*"
}
