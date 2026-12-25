//go:build darwin

package collector

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"path/filepath"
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
	out, err := run(ctx, "/usr/bin/nettop", "-L", "1", "-x", "-n", "-J", "interface,state,bytes_in,bytes_out,packets_in,packets_out")
	if err != nil {
		return nil, fmt.Errorf("nettop: %w", err)
	}
	conns, err := parseNettopConns([]byte(out))
	if err != nil {
		return nil, err
	}
	nameProcesses(ctx, conns)
	return conns, nil
}

// procNames помнит полные имена процессов, чтобы не запускать ps каждую секунду.
var procNames struct {
	mu sync.Mutex
	m  map[procID]procName
}

// В ключе есть имя от nettop: PID может достаться другой программе.
type procID struct {
	pid   int
	short string
}

// path со слов ядра, name и app из ps: их программа могла выбрать сама.
type procName struct{ name, app, path string }

func nameProcesses(ctx context.Context, conns []Connection) {
	p := &procNames
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range conns {
		if _, ok := p.m[procID{c.PID, c.Process}]; ok {
			continue
		}
		// Появился новый процесс: перечитываем всех, закрытые забываются.
		paths := readProcessPaths(ctx)
		p.m = map[procID]procName{}
		for _, c := range conns {
			n := procName{name: c.Process, app: c.Process, path: pidPath(c.PID)}
			if path, ok := paths[c.PID]; ok {
				n.name = filepath.Base(path)
				if n.app = appName(path); n.app == "" {
					n.app = n.name
				}
			}
			p.m[procID{c.PID, c.Process}] = n
		}
		break
	}
	for i := range conns {
		n := p.m[procID{conns[i].PID, conns[i].Process}]
		conns[i].Process, conns[i].App, conns[i].path = n.name, n.app, n.path
	}
}

func parseNettopConns(raw []byte) ([]Connection, error) {
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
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
		proto, tuple, ok := strings.Cut(name, " ")
		if !ok || !strings.Contains(tuple, "<->") {
			// Строка процесса: "Google Chrome H.1166"
			if dot := strings.LastIndex(name, "."); dot > 0 {
				proc = name[:dot]
				pid, _ = strconv.Atoi(name[dot+1:])
			}
			continue
		}
		local, remote, _ := strings.Cut(tuple, "<->")
		c := Connection{
			PID: pid, Process: proc, Proto: proto,
			Interface:  str(rec, "interface"),
			State:      str(rec, "state"),
			BytesIn:    num(rec, "bytes_in"),
			BytesOut:   num(rec, "bytes_out"),
			PacketsIn:  num(rec, "packets_in"),
			PacketsOut: num(rec, "packets_out"),
		}
		v6 := strings.HasSuffix(proto, "6")
		c.LocalAddr, c.LocalPort = splitHostPort(local, v6)
		c.RemoteAddr, c.RemotePort = splitHostPort(remote, v6)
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
