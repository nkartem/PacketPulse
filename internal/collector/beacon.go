package collector

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

// ---------- «маяки» ----------

// Вредоносная программа часто выходит на связь через равные промежутки: ждёт
// команд. Так же ведут себя проверка почты и обновлений, поэтому сам по себе
// маяк это не тревога, а повод посмотреть, что это за программа.

const (
	beaconMinGaps = 8 // промежутков, чтобы говорить о ритме
	beaconMin     = 15 * time.Second
	beaconMax     = 6 * time.Hour
	beaconBurst   = 5 * time.Second // соединения одной пачки считаем за одно
	beaconEvery   = 10 * time.Minute
	beaconWindow  = 24 * time.Hour
	beaconQuiet   = 7 * 24 * time.Hour
)

// Beacon это связь через равные промежутки.
type Beacon struct {
	App   string    `json:"app"`
	Host  string    `json:"host,omitempty"`
	Addr  string    `json:"addr"`
	Port  string    `json:"port"`
	Proto string    `json:"proto"`
	Scope string    `json:"scope"`
	Every int       `json:"every"` // секунд
	Count int       `json:"count"` // сколько раз
	Last  time.Time `json:"last"`
	Rx    uint64    `json:"rx"`
	Tx    uint64    `json:"tx"`
	Odd   bool      `json:"odd,omitempty"` // интернет и необычный порт
}

// EveryText: промежуток словами.
func (b Beacon) EveryText() string { return humanDuration(time.Duration(b.Every) * time.Second) }

// Beacons ищет маяки среди начал соединений, расставленных по времени.
func Beacons(starts []store.ConnStart) []Beacon {
	type group struct {
		b  Beacon
		at []time.Time
	}
	groups := map[string]*group{}
	for _, c := range starts {
		addr := stripZone(c.Addr)
		scope := scopeOf(addr)
		if scope != "internet" && scope != "lan" {
			continue
		}
		key := c.App + "|" + cmp.Or(c.Site, addr) + "|" + c.Port
		g := groups[key]
		if g == nil {
			port, _ := strconv.Atoi(c.Port)
			g = &group{b: Beacon{App: c.App, Host: c.Site, Port: c.Port, Proto: c.Proto, Scope: scope, Odd: scope == "internet" && !CommonPorts[port]}}
			groups[key] = g
		}
		g.b.Addr, g.b.Rx, g.b.Tx = addr, g.b.Rx+c.Rx, g.b.Tx+c.Tx
		if n := len(g.at); n == 0 || c.At.Sub(g.at[n-1]) >= beaconBurst {
			g.at = append(g.at, c.At)
		}
	}
	var res []Beacon
	for _, g := range groups {
		if every := rhythm(g.at); every > 0 {
			g.b.Every, g.b.Count, g.b.Last = int(every.Round(time.Second).Seconds()), len(g.at), g.at[len(g.at)-1]
			res = append(res, g.b)
		}
	}
	slices.SortFunc(res, func(a, b Beacon) int {
		if a.Odd != b.Odd {
			if a.Odd {
				return -1
			}
			return 1
		}
		return cmp.Or(b.Count-a.Count, cmp.Compare(a.App, b.App), cmp.Compare(a.Addr, b.Addr), cmp.Compare(a.Port, b.Port))
	})
	return res
}

// rhythm возвращает промежуток, если соединения идут ровно, иначе 0. Длинные
// паузы (Mac спал) не в счёт, но их должно быть мало.
func rhythm(at []time.Time) time.Duration {
	if len(at) <= beaconMinGaps {
		return 0
	}
	gaps := make([]time.Duration, len(at)-1)
	for i := range gaps {
		gaps[i] = at[i+1].Sub(at[i])
	}
	mid := slices.Sorted(slices.Values(gaps))[len(gaps)/2]
	if mid < beaconMin || mid > beaconMax {
		return 0
	}
	slack := max(mid*15/100, 2*time.Second)
	even, pauses := 0, 0
	for _, g := range gaps {
		switch {
		case (g - mid).Abs() <= slack:
			even++
		case g > mid*5/2:
			pauses++
		}
	}
	if n := len(gaps) - pauses; n < beaconMinGaps || pauses*3 > len(gaps) || even*5 < n*4 {
		return 0
	}
	return mid
}

type beaconWatch struct{ muted map[string]time.Time }

// check уведомляет только о маяках в интернет на необычный порт: остальные
// видны на вкладке «Анализ».
func (w *beaconWatch) check(now time.Time, beacons []Beacon) []store.Event {
	var res []store.Event
	for _, b := range beacons {
		if !b.Odd || !mute(&w.muted, b.App+"|"+cmp.Or(b.Host, b.Addr)+"|"+b.Port, now, beaconQuiet) {
			continue
		}
		res = append(res, store.Event{Time: now, Kind: suspectKind, Title: "Связь через равные промежутки",
			Text:    fmt.Sprintf("%s → %s · каждые %s, раз: %d", cmp.Or(b.App, "?"), net.JoinHostPort(cmp.Or(b.Host, b.Addr), b.Port), b.EveryText(), b.Count),
			Details: &store.EventDetails{App: b.App, Addr: b.Addr, Host: b.Host, Port: b.Port, Count: b.Count}})
	}
	return res
}

// mute: можно ли сообщить о key. Если да, то следующий раз не раньше чем через d.
func mute(m *map[string]time.Time, key string, now time.Time, d time.Duration) bool {
	if *m == nil {
		*m = map[string]time.Time{}
	}
	for k, until := range *m {
		if !now.Before(until) {
			delete(*m, k)
		}
	}
	if _, ok := (*m)[key]; ok {
		return false
	}
	(*m)[key] = now.Add(d)
	return true
}

// ---------- подбор пароля к этому Mac ----------

// loginPorts: сервисы Mac, которые спрашивают пароль.
var loginPorts = map[string]string{"22": "SSH", "445": "общий доступ к файлам", "548": "общий доступ к файлам", "5900": "общий экран"}

const (
	guessWindow = 5 * time.Minute
	guessMin    = 10 // соединений с одного адреса за это время
	guessBytes  = 250
	guessQuiet  = time.Hour
)

// guessWatch считает входящие соединения. Программа подбора после нескольких
// неверных паролей соединяется заново, а человек столько раз не ошибается.
type guessWatch struct {
	seen  map[string]time.Time // соединение -> когда видели
	tries map[string][]time.Time
	muted map[string]time.Time
}

func (w *guessWatch) conns(now time.Time, list []Connection) []store.Event {
	var res []store.Event
	for _, c := range list {
		if isTCP(c.Proto) && c.RemoteAddr != "*" && c.BytesIn > 0 {
			res = append(res, w.add(now, now, c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort)...)
		}
	}
	return res
}

// flows добавляет короткие соединения, которые видел только захват пакетов.
func (w *guessWatch) flows(now time.Time, list []shortFlow) []store.Event {
	var res []store.Event
	for _, f := range list {
		// Отказ занимает пару пустых пакетов: пароль там не спрашивали.
		if isTCP(f.Proto) && f.Rx >= guessBytes && f.Tx >= guessBytes {
			res = append(res, w.add(now, f.First, f.LocalAddr, f.LocalPort, f.RemoteAddr, f.RemotePort)...)
		}
	}
	return res
}

func isTCP(proto string) bool { return proto == "tcp4" || proto == "tcp6" }

func (w *guessWatch) add(now, at time.Time, laddr, lport, raddr, rport string) []store.Event {
	what, ok := loginPorts[lport]
	raddr = stripZone(raddr)
	if scope := scopeOf(raddr); !ok || scope != "internet" && scope != "lan" {
		return nil
	}
	if w.seen == nil {
		w.seen, w.tries = map[string]time.Time{}, map[string][]time.Time{}
	}
	// Замер и захват видят одно и то же соединение: считаем его один раз.
	k := tupleKey("tcp", laddr, lport, raddr, rport)
	_, old := w.seen[k]
	w.seen[k] = now
	if old {
		return nil
	}
	forget(w.seen, now, guessWindow)
	key := raddr + "|" + lport
	w.tries[key] = append(w.tries[key], at)
	for k, v := range w.tries {
		if v = slices.DeleteFunc(v, func(t time.Time) bool { return now.Sub(t) > guessWindow }); len(v) == 0 {
			delete(w.tries, k)
		} else {
			w.tries[k] = v
		}
	}
	n := len(w.tries[key])
	if n < guessMin || !mute(&w.muted, key, now, guessQuiet) {
		return nil
	}
	from := w.tries[key][0]
	return []store.Event{{Time: now, Kind: suspectKind, Title: "Похоже на подбор пароля к этому Mac",
		Text:    fmt.Sprintf("%s → порт %s (%s) · соединений за 5 минут: %d", raddr, lport, what, n),
		Details: &store.EventDetails{Addr: raddr, Port: lport, Count: n, From: &from}}}
}

// ---------- признаки атак в HTTP ----------

const (
	maxAttackQueue = 100 // в каждую сторону
	attackQuiet    = time.Hour
	attackPerHour  = 10 // уведомлений в час в каждую сторону, дальше одно общее
)

// httpAttack это запрос с признаком атаки, который увидел захват пакетов.
type httpAttack struct {
	out                bool // запрос ушёл с этого Mac
	remote, host, path string
	sign               wire.AttackSign
}

// attackQueue копит признаки до отправки. Одинаковые не повторяются, чтобы
// один адрес не занял всю очередь и не спрятал остальных.
type attackQueue struct {
	list []httpAttack
	lost map[bool]bool // исходящие, входящие: что-то не поместилось
}

func (q *attackQueue) add(a httpAttack) {
	if slices.ContainsFunc(q.list, func(b httpAttack) bool {
		return a.out == b.out && a.remote == b.remote && a.sign.Kind == b.sign.Kind
	}) {
		return
	}
	n := 0
	for _, b := range q.list {
		if a.out == b.out {
			n++
		}
	}
	if n >= maxAttackQueue {
		if q.lost == nil {
			q.lost = map[bool]bool{}
		}
		q.lost[a.out] = true
		return
	}
	q.list = append(q.list, a)
}

// attackWatch: адрес отправителя можно подделать, поэтому кроме тишины по
// каждому адресу есть общий предел в час. Он свой у входящих и исходящих:
// поток поддельных запросов снаружи не должен скрыть атаку с этого Mac.
type attackWatch struct {
	muted map[string]time.Time
	sent  map[bool][]time.Time
	many  map[string]time.Time
}

func (w *attackWatch) check(now time.Time, q attackQueue) []store.Event {
	if w.sent == nil {
		w.sent = map[bool][]time.Time{}
	}
	over := map[bool]bool{}
	for _, out := range []bool{true, false} {
		w.sent[out] = slices.DeleteFunc(w.sent[out], func(t time.Time) bool { return now.Sub(t) >= attackQuiet })
		over[out] = q.lost[out]
	}
	var res []store.Event
	for _, a := range q.list {
		key := fmt.Sprint(a.out, a.remote, a.sign.Kind)
		if until, ok := w.muted[key]; ok && now.Before(until) {
			continue
		}
		if len(w.sent[a.out]) >= attackPerHour {
			over[a.out] = true
			continue
		}
		mute(&w.muted, key, now, attackQuiet)
		w.sent[a.out] = append(w.sent[a.out], now)
		text := fmt.Sprintf("%s → этот Mac · %s", a.remote, a.path)
		if a.out {
			text = fmt.Sprintf("этот Mac → %s · %s", cmp.Or(a.host, a.remote), a.path)
		}
		res = append(res, store.Event{Time: now, Kind: suspectKind, Title: a.sign.Title, Text: text,
			Details: &store.EventDetails{Addr: a.remote, Host: a.host, Page: a.path}})
	}
	for _, out := range []bool{true, false} {
		if !over[out] || !mute(&w.many, fmt.Sprint(out), now, attackQuiet) {
			continue
		}
		title := "Много запросов с признаками атак к этому Mac"
		if out {
			title = "Много запросов с признаками атак с этого Mac"
		}
		res = append(res, store.Event{Time: now, Kind: suspectKind, Title: title,
			Text: "Показаны не все. Остальные видны на вкладке «Пакеты», кнопка «Признаки атак»"})
	}
	return res
}
