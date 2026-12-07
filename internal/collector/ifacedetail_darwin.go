//go:build darwin

package collector

import (
	"context"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var reAgent = regexp.MustCompile(`agent domain:(\S+) type:(\S+) flags:\S+ desc:"([^"]*)"`)

// IfaceDetail собирает всё о карте: ifconfig -v, описание, владельца туннеля
// и программы, которые сейчас через неё работают.
func (c *Collector) IfaceDetail(name string) IfaceDetail {
	d := IfaceDetail{Supported: true, Name: name, Members: []string{}, Agents: []string{}, Addrs: []string{}, Owners: []IfaceOwner{}, Users: []IfaceUser{}}
	found := false
	for _, it := range c.Snapshot().Interfaces {
		if it.Name == name {
			found = true
			d.HardwarePort, d.Addrs = it.HardwarePort, it.Addrs
		}
	}
	if !found {
		d.Error = "нет такой сетевой карты"
		return d
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	if out, err := run(ctx, "/sbin/ifconfig", "-v", name); err == nil {
		for i, line := range strings.Split(out, "\n") {
			t := strings.TrimSpace(line)
			if i == 0 {
				if _, rest, ok := strings.Cut(t, ": "); ok {
					d.Flags = rest
					if j := strings.Index(rest, " mtu "); j >= 0 {
						d.MTU = strings.Fields(rest[j+5:])[0]
						d.Flags = rest[:j]
					}
				}
				continue
			}
			k, v, _ := strings.Cut(t, ":")
			v = strings.TrimSpace(v)
			switch k {
			case "options":
				d.Options = v
			case "ether":
				d.MAC = strings.TrimSpace(strings.TrimPrefix(t, "ether"))
			case "media":
				d.Media = v
			case "status":
				d.Status = v
			case "type":
				d.Type = v
			case "link quality":
				d.LinkQuality = v
			case "uplink rate":
				d.Uplink = v
			case "downlink rate":
				d.Downlink = v
			case "scheduler":
				d.Scheduler = v
			case "generation id":
				d.Generation = v
			case "member":
				d.Members = append(d.Members, strings.Fields(v)[0])
			case "parent interface":
				d.Parent = v
			}
			if m := reAgent.FindStringSubmatch(t); m != nil {
				d.Agents = append(d.Agents, m[3]+" ("+m[1]+" · "+m[2]+")")
			}
		}
	}

	k := describeIface(name, d.HardwarePort, d.Type, d.Agents)
	d.Title, d.Kind, d.Description, d.CreatedBy, d.Guess = k.title, k.kind, k.desc, k.by, k.guess

	if strings.HasPrefix(name, "utun") {
		d.Owners = utunOwners(ctx, name)
		if len(d.Owners) > 0 {
			var names []string
			for _, o := range d.Owners {
				names = append(names, o.Process+" (PID "+o.PID+")")
			}
			d.CreatedBy = "процесс " + strings.Join(names, ", ")
		}
	}
	d.Users = ifaceUsers(ctx, name)
	return d
}

// utunOwners ищет процесс, который открыл туннель: у utunN управляющий
// сокет com.apple.net.utun_control с номером N+1. Без прав администратора
// macOS чаще всего прячет чужие сокеты, тогда список будет пустым.
func utunOwners(ctx context.Context, name string) []IfaceOwner {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "utun"))
	if err != nil {
		return nil
	}
	out, err := run(ctx, "/usr/sbin/netstat", "-anv", "-f", "systm")
	if err != nil {
		return nil
	}
	var res []IfaceOwner
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "kctl") || !strings.HasSuffix(strings.TrimSpace(line), "com.apple.net.utun_control") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		unit, _ := strconv.Atoi(f[len(f)-3])
		if unit != n+1 {
			continue
		}
		for _, x := range f {
			if i := strings.LastIndex(x, ":"); i > 0 {
				if _, err := strconv.Atoi(x[i+1:]); err == nil {
					res = append(res, IfaceOwner{Process: x[:i], PID: x[i+1:]})
					break
				}
			}
		}
	}
	return res
}

// ifaceUsers находит программы, у которых есть соединения через эту карту.
func ifaceUsers(ctx context.Context, name string) []IfaceUser {
	out, err := run(ctx, "/usr/bin/nettop", "-L", "1", "-x", "-n", "-J", "interface,bytes_in,bytes_out")
	if err != nil {
		return nil
	}
	paths := readProcessPaths(ctx)
	users := map[int]*IfaceUser{}
	var proc string
	var pid int
	lines := strings.Split(out, "\n")
	col := map[string]int{}
	if len(lines) > 0 {
		for i, h := range strings.Split(lines[0], ",") {
			col[strings.TrimSpace(h)] = i
		}
	}
	get := func(f []string, k string) string {
		if i, ok := col[k]; ok && i < len(f) {
			return strings.TrimSpace(f[i])
		}
		return ""
	}
	for _, line := range lines[1:] {
		f := strings.Split(line, ",")
		if len(f) < 4 || f[0] == "" {
			continue
		}
		if !strings.Contains(f[0], "<->") {
			if dot := strings.LastIndex(f[0], "."); dot > 0 {
				proc = f[0][:dot]
				pid, _ = strconv.Atoi(f[0][dot+1:])
				if p, ok := paths[pid]; ok {
					proc = filepath.Base(p)
				}
			}
			continue
		}
		if get(f, "interface") != name {
			continue
		}
		u := users[pid]
		if u == nil {
			u = &IfaceUser{Process: proc, PID: pid}
			users[pid] = u
		}
		in, _ := strconv.ParseUint(get(f, "bytes_in"), 10, 64)
		outB, _ := strconv.ParseUint(get(f, "bytes_out"), 10, 64)
		u.Conns++
		u.BytesIn += in
		u.BytesOut += outB
	}
	res := make([]IfaceUser, 0, len(users))
	for _, u := range users {
		res = append(res, *u)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].BytesIn+res[i].BytesOut > res[j].BytesIn+res[j].BytesOut })
	return res
}
