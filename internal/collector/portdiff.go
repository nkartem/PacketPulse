package collector

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Сравнение двух проверок портов одного устройства: что открылось и что
// закрылось. Говорим только то, что знаем: порт, который раньше не проверяли,
// не «открылся», а промолчавший не «закрылся».

const (
	portOpened   = "opened"   // был закрыт, теперь открыт
	portClosed   = "closed"   // был открыт, теперь отказывает
	portSilent   = "silent"   // был открыт, теперь молчит: закрыт брандмауэром или потерялся ответ
	portAnswered = "answered" // UDP: раньше молчал, теперь ответил
	portFound    = "found"    // открыт, но раньше его не проверяли

	portLogMax     = 20  // сколько последних проверок с изменениями помним
	portChangesMax = 100 // сколько изменений одной проверки храним
)

// PortChange это порт, который изменился между двумя проверками.
type PortChange struct {
	Port  int    `json:"port"`
	Proto string `json:"proto,omitempty"` // udp, пусто: TCP
	Name  string `json:"name"`
	Risk  string `json:"risk,omitempty"`
	Kind  string `json:"kind"`
}

// PortDiff это изменения, которые нашла одна проверка.
type PortDiff struct {
	At      time.Time    `json:"at"`
	Prev    time.Time    `json:"prev"` // с какой проверкой сравнили
	Changes []PortChange `json:"changes"`
	More    int          `json:"more,omitempty"` // сколько изменений не поместилось
}

// comparePorts сравнивает новую проверку с прошлой. wasChecked: проверяли ли
// раньше этот порт TCP.
func comparePorts(prev, cur *PortScan, wasChecked func(int) bool) []PortChange {
	type key struct {
		port  int
		proto string
	}
	index := func(s *PortScan) map[key]bool {
		m := map[key]bool{}
		for _, p := range s.Ports {
			m[key{p.Port, p.Proto}] = true
		}
		return m
	}
	was, now := index(prev), index(cur)
	var res []PortChange
	add := func(p OpenPort, kind string) {
		res = append(res, PortChange{p.Port, p.Proto, p.Name, p.Risk, kind})
	}
	for _, p := range cur.Ports {
		switch {
		case was[key{p.Port, p.Proto}]:
		case p.Proto == "" && wasChecked(p.Port):
			add(p, portOpened)
		case p.Proto == "" || prev.UDP == nil:
			add(p, portFound)
		case slices.Contains(prev.UDP.Silent, p.Port):
			add(p, portAnswered)
		default:
			add(p, portOpened)
		}
	}
	for _, p := range prev.Ports {
		switch {
		case now[key{p.Port, p.Proto}]:
		case p.Proto == "" && cur.refused[p.Port],
			p.Proto != "" && cur.UDP != nil && !slices.Contains(cur.UDP.Silent, p.Port):
			add(p, portClosed)
		default:
			add(p, portSilent)
		}
	}
	slices.SortStableFunc(res, func(a, b PortChange) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Proto, b.Proto))
	})
	return res
}

// setPorts записывает новую проверку портов и сравнивает её с прошлой.
func (r *DevCheck) setPorts(cur *PortScan) {
	prev := r.Ports
	// Результат старой версии: времени полной проверки в нём нет.
	if prev != nil && prev.Full && r.FullAt == nil {
		r.FullAt = &prev.At
	}
	r.PortsPrev = nil
	if prev != nil && !prev.Silent && !cur.Silent { // иначе сравнивать не с чем
		r.PortsPrev = &prev.At
		seen := map[int]bool{}
		for _, p := range r.loggedPorts() {
			seen[p] = true
		}
		changes := comparePorts(prev, cur, func(p int) bool {
			_, known := knownPorts[p]
			return known || seen[p] || r.FullAt != nil
		})
		if len(changes) > 0 {
			d := PortDiff{At: cur.At, Prev: prev.At, Changes: changes}
			if n := len(changes) - portChangesMax; n > 0 {
				d.Changes, d.More = changes[:portChangesMax], n
			}
			log := append([]PortDiff{d}, r.PortLog...)
			r.PortLog = log[:min(len(log), portLogMax)]
		}
	}
	if cur.Full {
		r.FullAt = &cur.At
	}
	r.Ports = cur
}

// loggedPorts: порты TCP из истории изменений. Обычная проверка смотрит и их,
// иначе не заметила бы, что закрывшийся порт открылся снова.
func (r *DevCheck) loggedPorts() []int {
	var res []int
	for _, d := range r.PortLog {
		for _, c := range d.Changes {
			if c.Proto == "" {
				res = append(res, c.Port)
			}
		}
	}
	return res
}

// newPorts: порты, которые открылись к последней проверке.
func (r *DevCheck) newPorts() []PortChange { return r.changed(portOpened) }

func (r *DevCheck) changed(kind string) []PortChange {
	if r.Ports == nil || len(r.PortLog) == 0 || !r.PortLog[0].At.Equal(r.Ports.At) {
		return nil
	}
	var res []PortChange
	for _, c := range r.PortLog[0].Changes {
		if c.Kind == kind {
			res = append(res, c)
		}
	}
	return res
}

// portEvent сообщает о портах, которые открылись с прошлой проверки.
func portEvent(d Device, r *DevCheck) *store.Event {
	fresh := r.newPorts()
	if len(fresh) == 0 {
		return nil
	}
	// Первым называем самый опасный.
	rank := map[string]int{"bad": 0, "warn": 1, "": 2}
	slices.SortStableFunc(fresh, func(a, b PortChange) int { return cmp.Compare(rank[a.Risk], rank[b.Risk]) })
	return &store.Event{Time: time.Now(), Kind: "port", Title: "На устройстве открылся порт", Text: portText(d, fresh),
		MAC: d.MAC, Danger: fresh[0].Risk == "bad", Details: &store.EventDetails{Addr: d.IP, Ports: eventPorts(fresh)}}
}

// closedEvent записывает в журнал событий порты, которые закрылись. Это не
// опасно, поэтому без уведомления.
func closedEvent(d Device, r *DevCheck) *store.Event {
	gone := r.changed(portClosed)
	if len(gone) == 0 {
		return nil
	}
	return &store.Event{Time: time.Now(), Kind: "portclosed", Title: "На устройстве закрылся порт", Text: portText(d, gone), MAC: d.MAC, Read: true,
		Details: &store.EventDetails{Addr: d.IP, Ports: eventPorts(gone)}}
}

// eventPorts: порты в том виде, в каком их хранят подробности события.
func eventPorts(list []PortChange) []string {
	res := make([]string, len(list))
	for i, c := range list {
		res[i] = strconv.Itoa(c.Port)
		if c.Proto != "" {
			res[i] += "/" + c.Proto
		}
	}
	return res
}

// portText: устройство, первый порт из списка и сколько ещё.
func portText(d Device, ports []PortChange) string {
	proto := "TCP"
	if ports[0].Proto == "udp" {
		proto = "UDP"
	}
	text := fmt.Sprintf("%s · %s %d · %s", deviceLabel(d), proto, ports[0].Port, ports[0].Name)
	if n := len(ports) - 1; n > 0 {
		text += fmt.Sprintf(" и ещё %d", n)
	}
	return text
}

// deviceLabel: имя устройства, если оно известно, и адрес.
func deviceLabel(d Device) string {
	if name := cmp.Or(d.Custom, d.Name, d.Hostname); name != "" {
		return name + " · " + d.IP
	}
	return d.IP
}
