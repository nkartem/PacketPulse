package collector

import (
	"cmp"
	"slices"
	"time"
)

// Список «Что исправить»: главное из последних проверок всех устройств,
// самое срочное первым. Новых запросов в сеть не делает.

// Срочность. Порядок констант это порядок в списке.
const (
	fixExploited = iota // дыра в этой версии программы, её уже используют в атаках
	fixBadPort          // открыт опасный порт
	fixCritical         // критическая дыра в этой версии
	fixModel            // то же, но найдено по модели: версию не сверяли
	fixHigh             // дыра высокой опасности
	fixNewPort          // порт недавно открылся
	fixAudit            // небезопасная настройка
	fixWarnPort         // порт лучше закрыть, если не нужен
)

const fixIDs = 3 // сколько номеров CVE называем

// Fix это одно дело: обновить программу или закрыть порт.
type Fix struct {
	IP     string    `json:"ip"`
	Level  string    `json:"level"`          // bad, warn
	Port   int       `json:"port,omitempty"` // для дела о порте
	Proto  string    `json:"proto,omitempty"`
	Name   string    `json:"name"` // сервис, программа или модель
	Desc   string    `json:"desc,omitempty"`
	Opened bool      `json:"opened,omitempty"` // порт открылся к последней проверке
	Do     string    `json:"do,omitempty"`     // что сделать, для находки аудита
	Proof  string    `json:"proof,omitempty"`
	Router bool      `json:"router,omitempty"`
	At     time.Time `json:"at"` // когда проверяли

	// Для дела об уязвимостях программы.
	Count     int      `json:"count,omitempty"` // критических, высоких и используемых в атаках
	Exploited int      `json:"exploited,omitempty"`
	Score     float64  `json:"score,omitempty"`
	IDs       []string `json:"ids,omitempty"`
	ByModel   bool     `json:"byModel,omitempty"`
	Distro    bool     `json:"distro,omitempty"`

	rank int
}

// FixList это ответ странице.
type FixList struct {
	Items   []Fix `json:"items"`
	Checked int   `json:"checked"` // сколько устройств проверено
	Devices int   `json:"devices"` // сколько устройств всего, без этого Mac
}

// Fixes собирает список по устройствам текущей сети.
func (c *Collector) Fixes() FixList {
	res := FixList{Items: []Fix{}}
	for _, d := range c.LAN().Devices {
		if d.IsSelf {
			continue
		}
		res.Devices++
		r := c.deviceCheck(d)
		if r == nil {
			continue
		}
		if r.Ports != nil || r.Vulns != nil {
			res.Checked++
		}
		res.Items = append(res.Items, deviceFixes(d, *r)...)
	}
	sortFixes(res.Items)
	return res
}

func sortFixes(items []Fix) {
	slices.SortStableFunc(items, func(a, b Fix) int {
		first := func(a, b bool) int { // true раньше
			switch {
			case a == b:
				return 0
			case a:
				return -1
			}
			return 1
		}
		// Роутер виден всей сети и стоит на границе с интернетом: он важнее.
		return cmp.Or(cmp.Compare(a.rank, b.rank), first(a.Router, b.Router), first(a.Opened, b.Opened), cmp.Compare(b.Score, a.Score))
	})
}

func deviceFixes(d Device, r DevCheck) []Fix {
	return slices.Concat(portFixes(d, &r), vulnFixes(d, &r), auditFixes(d, &r))
}

func auditFixes(d Device, r *DevCheck) []Fix {
	if r.Audit == nil {
		return nil
	}
	var res []Fix
	for _, a := range r.Audit.Findings {
		if a.Level == "info" || r.closedSince(r.Audit.At, a.Port) {
			continue
		}
		f := Fix{IP: d.IP, Router: d.IsRouter, At: r.Audit.At, Level: a.Level, Port: a.Port, Name: a.Title, Desc: a.Desc, Do: a.Do, Proof: a.Proof, rank: fixAudit}
		if a.Level == "bad" {
			f.rank = fixBadPort
		}
		res = append(res, f)
	}
	return res
}

func portFixes(d Device, r *DevCheck) []Fix {
	if r.Ports == nil {
		return nil
	}
	type key struct {
		port  int
		proto string
	}
	fresh := map[key]bool{}
	for _, p := range r.newPorts() {
		fresh[key{p.Port, p.Proto}] = true
	}
	var res []Fix
	for _, p := range r.Ports.Ports {
		f := Fix{IP: d.IP, Router: d.IsRouter, At: r.Ports.At, Level: "warn", Port: p.Port, Proto: p.Proto, Name: p.Name, Desc: p.Desc, Opened: fresh[key{p.Port, p.Proto}]}
		switch {
		case p.Risk == "bad":
			f.Level, f.rank = "bad", fixBadPort
		case f.Opened:
			f.rank = fixNewPort
		case p.Risk == "warn":
			f.rank = fixWarnPort
		default:
			continue
		}
		res = append(res, f)
	}
	return res
}

// vulnFixes: одно дело на программу, а не на каждую запись базы, потому что
// все её дыры закрывает одно обновление.
func vulnFixes(d Device, r *DevCheck) []Fix {
	if r.Vulns == nil {
		return nil
	}
	byName := map[string]*Fix{}
	var order []*Fix
	vulns := slices.Clone(r.Vulns.Vulns)
	slices.SortStableFunc(vulns, func(a, b Vuln) int { // какие номера назвать первыми
		if a.Exploited != b.Exploited {
			if a.Exploited {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.Score, a.Score)
	})
	for _, v := range vulns {
		serious := v.Exploited || v.Severity == "critical" || v.Severity == "high"
		if !serious || v.Similar || r.portGone(v.Port, v.Product) {
			continue
		}
		rank := fixHigh
		switch {
		case v.ByModel:
			rank = fixModel
		case v.Exploited:
			rank = fixExploited
		case v.Severity == "critical":
			rank = fixCritical
		}
		f := byName[v.Product]
		if f == nil {
			f = &Fix{IP: d.IP, Router: d.IsRouter, At: r.Vulns.At, Name: v.Product, ByModel: v.ByModel, Distro: r.fromDistro(v.Product), rank: rank}
			byName[v.Product] = f
			order = append(order, f)
		}
		f.rank = min(f.rank, rank)
		f.Score = max(f.Score, v.Score)
		if f.Count++; v.Exploited {
			f.Exploited++
		}
		if len(f.IDs) < fixIDs {
			f.IDs = append(f.IDs, v.ID)
		}
	}
	var res []Fix
	for _, f := range order {
		f.Level = "bad"
		if f.rank == fixModel || f.rank == fixHigh {
			f.Level = "warn"
		}
		res = append(res, *f)
	}
	return res
}

// portGone: сервис с дырой точно закрыли, и той же программы нет на другом
// порту: база хранит один порт на программу.
func (r *DevCheck) portGone(port int, product string) bool {
	return r.closedSince(r.Vulns.At, port) && !slices.ContainsFunc(r.Ports.Ports, func(p OpenPort) bool {
		return slices.ContainsFunc(p.Products, func(x Product) bool { return x.Name+" "+x.Version == product })
	})
}

// closedSince: после at порт TCP ответил отказом. Промолчавший порт закрытым
// не считаем.
func (r *DevCheck) closedSince(at time.Time, port int) bool {
	if port == 0 || r.Ports == nil || r.Ports.Silent || !r.Ports.At.After(at) ||
		slices.ContainsFunc(r.Ports.Ports, func(p OpenPort) bool { return p.Port == port && p.Proto == "" }) {
		return false
	}
	for _, d := range r.PortLog { // новые первыми
		for _, c := range d.Changes {
			if c.Port == port && c.Proto == "" {
				return c.Kind == portClosed
			}
		}
	}
	return false
}

func (r *DevCheck) fromDistro(product string) bool {
	return slices.ContainsFunc(r.Vulns.Checked, func(c VulnCheck) bool { return c.Distro && c.Name == product })
}
