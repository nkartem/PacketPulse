package server

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/nkartem/PacketPulse/internal/brand"
	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

// Находки из других мест приложения добавляем к оценке соединений: маяки,
// признаки атак, автозапуск, уязвимости устройств. Всё это агент уже собрал,
// новых запросов в сеть здесь нет.

type findings struct {
	beacons   []collector.Beacon
	attacks   []wire.Attack
	autostart []collector.AutostartItem
	events    []store.Event // только за выбранный отрезок
	fixes     []collector.Fix
}

// addSigns дописывает соединениям находки и пересчитывает оценку. Признак атаки
// и опасная запись автозапуска сразу делают соединение подозрительным.
// Остальные находки требуют внимания, а подозрительны только вместе с другой
// находкой или с новым адресатом: по одной они часто безобидны.
func addSigns(a *analysis, f findings) {
	for _, b := range f.beacons { // маяк мал и мог не попасть в список крупнейших
		if b.Odd && !slices.ContainsFunc(a.Flows, func(v flowView) bool { return sameBeacon(b, v) }) {
			name, by := brand.Of(b.Host, "")
			a.Flows = append(a.Flows, flowView{Brand: name, BrandBy: by, App: b.App, Host: b.Host, Addr: b.Addr, Port: b.Port, Proto: b.Proto, Scope: b.Scope,
				Rx: b.Rx, Tx: b.Tx, Count: b.Count, Last: b.Last.Unix(), Label: "normal"})
			a.Counts["normal"]++
			a.TotalRx += b.Rx
			a.TotalTx += b.Tx
		}
	}
	started := startupSigns(f)
	for i := range a.Flows {
		v := &a.Flows[i]
		var found []reason
		bad := false
		for _, b := range f.beacons {
			if b.Odd && sameBeacon(b, *v) {
				found = append(found, reason{"rhythm", "Связь через равные промежутки, каждые " + b.EveryText()})
				break
			}
		}
		if at := attackSigns(f.attacks, v.Addr); len(at) > 0 {
			found, bad = append(found, at...), true
		}
		if s, ok := started[v.App]; ok && v.App != "" && v.Scope == "internet" {
			found, bad = append(found, s.reasons...), bad || s.bad
		}
		if v.Scope == "lan" {
			for _, x := range f.fixes { // самые важные идут первыми
				if x.IP == v.Addr && x.Level == "bad" {
					text := "На этом устройстве найдена опасная настройка или открытый порт: "
					if x.Count > 0 {
						text = "У этого устройства возможна опасная уязвимость: "
					}
					found = append(found, reason{"device", text + x.Name})
					break
				}
			}
		}
		if len(found) == 0 {
			continue
		}
		var reasons []reason
		isNew := false
		for _, r := range v.Reasons {
			if r.Code != "ok" {
				reasons = append(reasons, r)
				isNew = isNew || r.Code == "new"
			}
		}
		v.Reasons = append(reasons, found...)
		a.Counts[v.Label]--
		if bad || isNew || len(found) > 1 || v.Label == "suspicious" {
			v.Label = "suspicious"
		} else {
			v.Label = "standard"
		}
		a.Counts[v.Label]++
	}
	sortFlows(a.Flows)
}

func sameBeacon(b collector.Beacon, v flowView) bool {
	return b.App == v.App && b.Port == v.Port && (b.Addr == v.Addr || b.Host != "" && b.Host == v.Host)
}

// attackSigns: признаки атак в запросах HTTP от адреса и к нему, без повторов.
func attackSigns(list []wire.Attack, addr string) (res []reason) {
	for _, at := range list {
		r := reason{Code: "attack"}
		switch addr {
		case at.Client:
			r.Text = "С этого адреса пришёл запрос с признаком атаки: " + at.Title
		case at.Server:
			r.Text = "На этот адрес ушёл запрос с признаком атаки: " + at.Title
		default:
			continue
		}
		if !slices.Contains(res, r) {
			res = append(res, r)
		}
	}
	return res
}

type startup struct {
	reasons []reason
	bad     bool
}

// startupSigns: программы, у которых что-то не так с автозапуском.
func startupSigns(f findings) map[string]startup {
	res := map[string]startup{}
	add := func(app, text string, bad bool) {
		s, r := res[app], reason{"autostart", text}
		if app == "" || slices.Contains(s.reasons, r) {
			return
		}
		res[app] = startup{append(s.reasons, r), s.bad || bad}
	}
	for _, e := range f.events {
		if e.Kind == "autostart" {
			add(collector.AutostartEventApp(e), "Автозапуск этой программы появился или изменился за выбранный период", false)
		}
	}
	for _, it := range f.autostart {
		if it.Disabled {
			continue
		}
		switch it.Worst() {
		case "bad":
			add(it.App(), "Программа запускается сама, и её запись в автозапуске опасна", true)
		case "warn":
			add(it.App(), "Программа запускается сама, и её запись в автозапуске стоит проверить", false)
		}
	}
	return res
}

func sortFlows(flows []flowView) {
	rank := map[string]int{"suspicious": 0, "standard": 1, "normal": 2}
	slices.SortStableFunc(flows, func(a, b flowView) int {
		return cmp.Or(rank[a.Label]-rank[b.Label], cmp.Compare(b.Rx+b.Tx, a.Rx+a.Tx))
	})
}

// lazy хранит ответ, который долго собирать, и обновляет его в фоне, когда он
// устарел: вкладка опрашивает агента каждые 15 секунд и ждать не должна.
type lazy[T any] struct {
	ttl  time.Duration
	load func(context.Context) (T, bool) // false: не вышло, оставить прежний

	mu   sync.Mutex
	val  T
	at   time.Time
	busy chan struct{} // закроется, когда обновление закончится
}

func (l *lazy[T]) refresh() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy != nil {
		return l.busy
	}
	done := make(chan struct{})
	if !l.at.IsZero() && time.Since(l.at) < l.ttl {
		close(done)
		return done
	}
	l.busy = done
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		v, ok := l.load(ctx)
		l.mu.Lock()
		if ok {
			l.val = v
		}
		l.at, l.busy = time.Now(), nil
		l.mu.Unlock()
		close(done)
	}()
	return done
}

// get ждёт обновления, пока жив ctx, и отдаёт то, что есть.
func (l *lazy[T]) get(ctx context.Context) T {
	select {
	case <-l.refresh():
	case <-ctx.Done():
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.val
}

type findingSource struct {
	wait      time.Duration // сколько ждать находок
	st        *store.Store
	attacks   lazy[[]wire.Attack]
	autostart lazy[[]collector.AutostartItem]
	fixes     lazy[[]collector.Fix]
}

const findingsWait = 2 * time.Second

func newFindingSource(c *collector.Collector, st *store.Store, s *wire.Session) *findingSource {
	return &findingSource{st: st, wait: findingsWait,
		attacks: lazy[[]wire.Attack]{ttl: time.Minute, load: func(ctx context.Context) ([]wire.Attack, bool) {
			// В открытом файле чужая сеть: её адреса могут случайно совпасть с нашими.
			if s.Status().Source == "file" {
				return nil, true
			}
			res, err := s.Attacks(ctx, "")
			return res.Items, err == nil
		}},
		autostart: lazy[[]collector.AutostartItem]{ttl: 5 * time.Minute, load: func(ctx context.Context) ([]collector.AutostartItem, bool) {
			return c.Autostart(ctx).Items, true
		}},
		fixes: lazy[[]collector.Fix]{ttl: time.Minute, load: func(context.Context) ([]collector.Fix, bool) {
			return c.Fixes().Items, true
		}},
	}
}

// collect собирает находки. mac: смотрим сам Mac, тогда нужны и программы.
func (s *findingSource) collect(ctx context.Context, since time.Time, mac bool) (findings, error) {
	ctx, cancel := context.WithTimeout(ctx, s.wait)
	defer cancel()
	s.attacks.refresh()
	s.fixes.refresh()
	var f findings
	if mac {
		s.autostart.refresh()
		events, _, err := s.st.Events(1000)
		if err != nil {
			return f, err
		}
		f.events = slices.DeleteFunc(events, func(e store.Event) bool { return e.Time.Before(since) })
		f.autostart = s.autostart.get(ctx)
	}
	f.attacks, f.fixes = s.attacks.get(ctx), s.fixes.get(ctx)
	return f, nil
}
