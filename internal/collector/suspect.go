package collector

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Подозрительная активность: правила простые, причину видно в уведомлении.
// Те же списки портов использует вкладка «Анализ».

// CommonPorts: порты интернета, которые для домашнего компьютера обычны.
var CommonPorts = map[int]bool{
	80: true, 443: true, 53: true, 123: true, 853: true,
	993: true, 995: true, 587: true, 465: true, 143: true,
}

// RiskyPorts: порты, соединение с которыми в интернете повод насторожиться.
var RiskyPorts = map[int]string{
	23: "Telnet (открытый вход без шифрования)", 21: "FTP (передача файлов открытым текстом)",
	445: "SMB (общий доступ Windows наружу)", 139: "NetBIOS наружу",
	3389: "RDP (удалённый рабочий стол наружу)", 3306: "база данных наружу", 5432: "база данных наружу",
}

const (
	scanWindow   = time.Minute
	portsPerMin  = 20 // разных портов одного адреса за минуту
	hostsPerMin  = 30 // разных адресов на одном порту за минуту
	suspectQuiet = 24 * time.Hour
	suspectKind  = "suspicious"
)

type suspectWatch struct {
	ready bool
	seen  map[string]time.Time            // соединение -> когда видели последний раз
	ports map[string]map[string]time.Time // программа и адрес -> порт -> когда открыли
	hosts map[string]map[string]time.Time // программа и порт -> адрес -> когда открыли
	muted map[string]time.Time
}

func newSuspectWatch() *suspectWatch {
	return &suspectWatch{seen: map[string]time.Time{}, ports: map[string]map[string]time.Time{},
		hosts: map[string]map[string]time.Time{}, muted: map[string]time.Time{}}
}

// observe смотрит на очередной замер соединений. Учитывает только TCP: у UDP
// (торренты, звонки) десятки адресатов в минуту это обычное дело.
func (w *suspectWatch) observe(now time.Time, conns []Connection) []store.Event {
	var res []store.Event
	alert := func(key, title, text string, d store.EventDetails) {
		if now.Before(w.muted[key]) {
			return
		}
		w.muted[key] = now.Add(suspectQuiet)
		res = append(res, store.Event{Time: now, Kind: suspectKind, Title: title, Text: text, Details: &d})
	}
	for _, c := range conns {
		port, err := strconv.Atoi(c.RemotePort)
		addr := stripZone(c.RemoteAddr)
		scope := scopeOf(addr)
		// Сам агент по просьбе пользователя проверяет порты устройств.
		if err != nil || !strings.HasPrefix(c.Proto, "tcp") || c.PID == os.Getpid() || scope != "internet" && scope != "lan" {
			continue
		}
		k := strconv.Itoa(c.PID) + "|" + tupleKey(c.Proto, c.LocalAddr, c.LocalPort, addr, c.RemotePort)
		_, old := w.seen[k]
		w.seen[k] = now
		if old {
			continue
		}
		app := cmp.Or(c.App, c.Process)
		base := store.EventDetails{App: app, PIDs: []int{c.PID}, Path: c.path}
		if what, bad := RiskyPorts[port]; bad && scope == "internet" {
			alert("port|"+app+"|"+c.RemotePort, "Подозрительное соединение",
				fmt.Sprintf("%s → %s · небезопасный порт: %s", app, net.JoinHostPort(addr, c.RemotePort), what), with(base, func(d *store.EventDetails) {
					d.Addr, d.Host, d.Port = addr, c.Site, c.RemotePort
				}))
		}
		if !w.ready {
			continue // открыто до запуска агента: когда именно, неизвестно
		}
		// Вторая копия PacketPulse проверяет порты домашних устройств, как и сам
		// агент. Молчать о ней нельзя (в её процесс могли вмешаться), поэтому
		// остаётся запись в журнале. Счёт у неё свой: чужая программа с тем же
		// именем за ней не спрячется.
		who, own := app, scope == "lan" && sameAgent(c.PID)
		if own {
			who = ownMark + app
		}
		if n := note(w.ports, who+"|"+addr, c.RemotePort, now); n >= portsPerMin {
			ports := w.ports[who+"|"+addr]
			d := with(base, func(d *store.EventDetails) {
				d.Addr, d.Ports, d.From, d.Count = addr, byNumber(ports), earliest(ports), n
			})
			text := fmt.Sprintf("%s → %s · разных портов за минуту: %d", app, addr, n)
			if own {
				w.own(&res, now, "ports|"+who+"|"+addr, "Проверка портов другой копией PacketPulse", text, d)
			} else {
				alert("ports|"+who+"|"+addr, "Похоже на перебор портов", text, d)
			}
		}
		if scope == "internet" && CommonPorts[port] {
			continue // браузер открывает десятки сайтов за минуту
		}
		if n := note(w.hosts, who+"|"+scope+"|"+c.RemotePort, addr, now); n >= hostsPerMin {
			hosts := w.hosts[who+"|"+scope+"|"+c.RemotePort]
			d := with(base, func(d *store.EventDetails) {
				d.Port, d.Hosts, d.From, d.Count = c.RemotePort, slices.Sorted(maps.Keys(hosts)), earliest(hosts), n
			})
			key, text := "hosts|"+who+"|"+scope+"|"+c.RemotePort, fmt.Sprintf("%s · порт %s · разных адресов за минуту: %d", app, c.RemotePort, n)
			if own {
				w.own(&res, now, key, "Проверка сети другой копией PacketPulse", text, d)
			} else {
				alert(key, "Похоже на перебор адресов", text, d)
			}
		}
	}
	w.ready = true
	forget(w.seen, now, forgetConn)
	for _, m := range []map[string]map[string]time.Time{w.ports, w.hosts} {
		for k, v := range m {
			if forget(v, now, scanWindow); len(v) == 0 {
				delete(m, k)
			}
		}
	}
	for k, until := range w.muted {
		if !now.Before(until) {
			delete(w.muted, k)
		}
	}
	return res
}

const (
	ownKind = "own"
	ownMark = "\x00" // впереди имени программы: таких имён не бывает
)

// own записывает в журнал событий то, что делает другая копия PacketPulse.
func (w *suspectWatch) own(res *[]store.Event, now time.Time, key, title, text string, d store.EventDetails) {
	if now.Before(w.muted[key]) {
		return
	}
	w.muted[key] = now.Add(suspectQuiet)
	d.Copy = copySame
	*res = append(*res, store.Event{Time: now, Kind: ownKind, Title: title, Text: text, Read: true, Details: &d})
}

func with(d store.EventDetails, f func(*store.EventDetails)) store.EventDetails {
	f(&d)
	return d
}

// byNumber возвращает порты по возрастанию.
func byNumber(ports map[string]time.Time) []string {
	return slices.SortedFunc(maps.Keys(ports), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
	})
}

func earliest(m map[string]time.Time) *time.Time {
	var res *time.Time
	for _, t := range m {
		if res == nil || t.Before(*res) {
			res = &t
		}
	}
	return res
}

// note запоминает значение и возвращает, сколько разных было за последнюю минуту.
func note(m map[string]map[string]time.Time, key, val string, now time.Time) int {
	if m[key] == nil {
		m[key] = map[string]time.Time{}
	}
	m[key][val] = now
	forget(m[key], now, scanWindow)
	return len(m[key])
}

func forget(m map[string]time.Time, now time.Time, after time.Duration) {
	for k, at := range m {
		if now.Sub(at) > after {
			delete(m, k)
		}
	}
}

// routerWatch замечает подмену роутера (ARP spoofing): адрес роутера вдруг
// отвечает с MAC другого устройства этой же сети. Просто новый MAC у того же
// адреса это другая сеть или новый роутер, об этом молчим.
type routerWatch struct {
	ip, mac string
	others  map[string]string // MAC -> IP устройств, которые видели рядом с этим роутером
	muted   time.Time
}

func (w *routerWatch) check(now time.Time, lan LANInfo) *store.Event {
	var router Device
	for _, d := range lan.Devices {
		if d.IsRouter && d.MAC != "" {
			router = d
		}
	}
	if router.MAC == "" {
		return nil
	}
	if router.IP == w.ip && router.MAC != w.mac {
		if ip, ok := w.others[router.MAC]; ok {
			if now.Before(w.muted) {
				return nil
			}
			w.muted = now.Add(suspectQuiet)
			return &store.Event{Time: now, Kind: suspectKind, Title: "Возможна подмена роутера",
				Text: fmt.Sprintf("Адрес роутера %s теперь отвечает с MAC устройства %s. Трафик может идти через него", w.ip, ip), MAC: router.MAC, Details: &store.EventDetails{Addr: w.ip}}
		}
	}
	if router.IP != w.ip || router.MAC != w.mac {
		*w = routerWatch{ip: router.IP, mac: router.MAC, others: map[string]string{}}
	}
	for _, d := range lan.Devices {
		if d.MAC != "" && d.MAC != w.mac && !d.IsRouter && !d.IsSelf {
			w.others[d.MAC] = d.IP
		}
	}
	return nil
}
