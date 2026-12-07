//go:build darwin

package collector

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const firewallPath = "/usr/libexec/ApplicationFirewall/socketfilterfw"

// Firewall собирает настройки встроенного фаервола macOS и pf,
// а также список портов, которые слушают программы.
func (c *Collector) Firewall() FirewallInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	fw := FirewallInfo{Supported: true, Root: os.Geteuid() == 0, Apps: []FirewallApp{}, Listening: []ListenPort{}}

	ask := func(flag string) string {
		out, _ := run(ctx, firewallPath, flag)
		return strings.TrimSpace(out)
	}
	state := ask("--getglobalstate")
	fw.RawState = state
	fw.Enabled = strings.Contains(state, "enabled") || strings.Contains(state, "State = 1") || strings.Contains(state, "State = 2")
	fw.BlockAll = strings.Contains(ask("--getblockall"), "enabled") || strings.Contains(state, "State = 2")
	signed := ask("--getallowsigned")
	fw.AllowSignedBuiltin = strings.Contains(strings.SplitN(signed, "\n", 2)[0], "ENABLED")
	fw.AllowSignedDownloaded = strings.Contains(signed, "downloaded signed software ENABLED")
	fw.Stealth = strings.Contains(ask("--getstealthmode"), " on")
	logMode := ask("--getloggingmode")
	if strings.Contains(logMode, "managed") {
		fw.Managed = true
	} else {
		fw.Logging = strings.Contains(logMode, "on")
	}

	// Список программ с правилами: "1 : /Applications/X.app\n\t(Allow incoming connections)"
	apps := ask("--listapps")
	var cur *FirewallApp
	for _, line := range strings.Split(apps, "\n") {
		t := strings.TrimSpace(line)
		if i := strings.Index(t, " : "); i > 0 && !strings.HasPrefix(t, "(") {
			fw.Apps = append(fw.Apps, FirewallApp{Path: strings.TrimSpace(t[i+3:])})
			cur = &fw.Apps[len(fw.Apps)-1]
			continue
		}
		if cur != nil && strings.HasPrefix(t, "(") {
			cur.Allowed = strings.Contains(strings.ToLower(t), "allow")
			cur.Rule = strings.Trim(t, "()")
		}
	}

	// pf: пакетный фильтр ядра (нужны права администратора)
	if fw.Root {
		if out, err := run(ctx, "/sbin/pfctl", "-s", "info"); err == nil {
			fw.PFStatus = firstLine(out)
			fw.PFEnabled = strings.Contains(out, "Status: Enabled")
		}
		if out, err := run(ctx, "/sbin/pfctl", "-s", "rules"); err == nil {
			for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
				if l = strings.TrimSpace(l); l != "" {
					fw.PFRules = append(fw.PFRules, l)
				}
			}
		}
	}

	fw.Listening = readListening(ctx)
	return fw
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return l
}

// readListening ищет сокеты в состоянии Listen через nettop.
// netstat, запущенный из нашей программы, на новых macOS их не показывает.
func readListening(ctx context.Context) []ListenPort {
	out, err := run(ctx, "/usr/bin/nettop", "-L", "1", "-x", "-n", "-J", "state")
	if err != nil {
		return nil
	}
	paths := readProcessPaths(ctx)
	res := []ListenPort{}
	seen := map[string]bool{}
	var proc, pid string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, ",")
		if len(f) < 2 || f[0] == "" {
			continue
		}
		protoTuple, ok := strings.CutPrefix(f[0], "tcp")
		if !ok || !strings.Contains(f[0], "<->") {
			if dot := strings.LastIndex(f[0], "."); dot > 0 && !strings.Contains(f[0], "<->") {
				proc, pid = f[0][:dot], f[0][dot+1:]
				if n, err := strconv.Atoi(pid); err == nil {
					if p, ok := paths[n]; ok {
						proc = filepath.Base(p)
					}
				}
			}
			continue
		}
		if strings.TrimSpace(f[1]) != "Listen" {
			continue
		}
		ver, tuple, _ := strings.Cut(protoTuple, " ")
		local, _, _ := strings.Cut(tuple, "<->")
		addr, port := splitHostPort(local, ver == "6")
		key := ver + addr + port + pid
		if seen[key] {
			continue
		}
		seen[key] = true
		lp := ListenPort{Proto: "tcp" + ver, Addr: addr, Port: port, Process: proc, PID: pid}
		lp.Exposed = scopeOf(addr) != "local"
		lp.Service = serviceName("tcp", port, "")
		res = append(res, lp)
	}
	return res
}
