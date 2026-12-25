package collector

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// ---------- пропал интернет ----------

const offlineAfter = 3 // проверок подряд без ответа

type netWatch struct {
	wasOnline bool
	fails     int
	since     time.Time // первая неудачная проверка подряд
}

// observe учитывает проверку связи и возвращает событие, если связь
// пропала или вернулась. Пока интернета не было ни разу, молчит: в такой
// сети проверочные адреса могут быть просто закрыты.
func (w *netWatch) observe(ok bool, now time.Time) *store.Event {
	if !ok {
		if w.fails == 0 {
			w.since = now
		}
		w.fails++
		if w.wasOnline && w.fails == offlineAfter {
			since := w.since
			return &store.Event{Time: now, Kind: "offline", Title: "Пропал интернет", Text: "Нет ответа с " + w.since.Format("15:04:05"), Details: &store.EventDetails{From: &since}}
		}
		return nil
	}
	lost := w.wasOnline && w.fails >= offlineAfter
	since := w.since
	w.wasOnline, w.fails = true, 0
	if !lost {
		return nil
	}
	return &store.Event{Time: now, Kind: "online", Title: "Интернет снова работает", Text: "Связи не было " + humanDuration(now.Sub(since)), Details: &store.EventDetails{From: &since}}
}

func humanDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d сек", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d мин", int(d.Minutes()))
	}
	return fmt.Sprintf("%d ч %d мин", int(d.Hours()), int(d.Minutes())%60)
}

// ---------- необычно большая отправка ----------

const (
	uploadWindow = 10 * time.Minute
	uploadMin    = 100 << 20 // меньше за 10 минут не интересно
	uploadFactor = 5         // во сколько раз больше обычного
	uploadQuiet  = 6 * time.Hour
)

// upload это отправка одного процесса в интернет за минуту.
type upload struct {
	app    string
	pid    int
	path   string
	own    bool // другая копия PacketPulse
	minute time.Time
	bytes  uint64
}

// uploader: у копии PacketPulse счёт отдельный, чтобы под её именем не
// спряталась чужая программа.
type uploader struct {
	app string
	own bool
}

type uploadWatch struct {
	sent  map[uploader][]upload
	muted map[uploader]time.Time
}

func newUploadWatch() *uploadWatch {
	return &uploadWatch{sent: map[uploader][]upload{}, muted: map[uploader]time.Time{}}
}

func (u *uploadWatch) add(rows []upload) {
	for _, r := range rows {
		k := uploader{r.app, r.own}
		// Агент отдаёт счёт каждые 10 секунд: складываем в минуты.
		i := slices.IndexFunc(u.sent[k], func(o upload) bool { return o.pid == r.pid && o.minute.Equal(r.minute) })
		if i >= 0 {
			u.sent[k][i].bytes += r.bytes
		} else {
			u.sent[k] = append(u.sent[k], r)
		}
	}
}

// check сравнивает отправку за последние 10 минут с обычной для программы.
func (u *uploadWatch) check(now time.Time, typical func(app string) float64) []store.Event {
	var res []store.Event
	for who, rows := range u.sent {
		rows = slices.DeleteFunc(rows, func(r upload) bool { return now.Sub(r.minute) >= uploadWindow })
		if u.sent[who] = rows; len(rows) == 0 {
			delete(u.sent, who)
			continue
		}
		var sum uint64
		from, pids, paths := rows[0].minute, map[int]uint64{}, map[int]string{}
		for _, r := range rows {
			sum += r.bytes
			pids[r.pid] += r.bytes
			paths[r.pid] = r.path
			if r.minute.Before(from) {
				from = r.minute
			}
		}
		if sum < uploadMin || now.Before(u.muted[who]) {
			continue
		}
		usual := typical(who.app)
		if float64(sum) < uploadFactor*usual {
			continue
		}
		u.muted[who] = now.Add(uploadQuiet)
		text := fmt.Sprintf("%s: %s за 10 минут", who.app, humanBytes(float64(sum)))
		if usual > 0 {
			text += ", обычно около " + humanBytes(usual)
		}
		// Первым процесс, который отправил больше всех.
		top := slices.SortedFunc(maps.Keys(pids), func(a, b int) int { return cmp.Or(cmp.Compare(pids[b], pids[a]), cmp.Compare(a, b)) })
		d := &store.EventDetails{App: who.app, PIDs: top[:min(len(top), maxProcCards)], Path: paths[top[0]], Bytes: sum, Usual: uint64(usual), From: &from}
		e := store.Event{Time: now, Kind: "upload", Title: "Необычно большая отправка", Text: text, Details: d}
		if who.own { // тест скорости в другой копии: только запись в журнал
			d.Copy = copySame
			e.Kind, e.Title, e.Read = ownKind, "Другая копия PacketPulse отправила много данных", true
		}
		res = append(res, e)
	}
	return res
}

func humanBytes(n float64) string {
	if n >= 1<<30 {
		return fmt.Sprintf("%.1f GB", n/(1<<30))
	}
	return fmt.Sprintf("%.0f MB", n/(1<<20))
}

// ---------- новое устройство ----------

const learnDevices = 10 * time.Minute // в незнакомой сети сначала запоминаем всех молча

type deviceWatch struct {
	st      *store.Store
	pending map[string]bool // увидели впервые: ждём повтора, чтобы узнать производителя
}

// networkID отличает одну сеть от другой по MAC роутера.
func networkID(lan LANInfo) string {
	for _, d := range lan.Devices {
		if d.IsRouter {
			return d.MAC
		}
	}
	return ""
}

func (w *deviceWatch) check(now time.Time, lan LANInfo) ([]store.Event, error) {
	id := networkID(lan)
	if id == "" {
		return nil, nil
	}
	known, since, err := w.st.Devices(id)
	if err != nil {
		return nil, err
	}
	silent := since.IsZero() || now.Sub(since) < learnDevices
	pending := map[string]bool{}
	var res []store.Event
	for _, d := range lan.Devices {
		if d.IsSelf || !d.Online || d.MAC == "" || known[d.MAC] {
			continue
		}
		name := cmp.Or(d.Custom, d.Name, d.Hostname)
		if !silent && !w.pending[d.MAC] {
			pending[d.MAC] = true
			continue
		}
		if err := w.st.AddDevice(id, d.MAC, name, now); err != nil {
			return res, err
		}
		known[d.MAC] = true
		if silent {
			continue
		}
		text := d.IP
		if name != "" {
			text = name + " · " + text
		}
		if d.RandomMAC {
			text += " · случайный MAC, это может быть знакомый телефон"
		} else if d.Vendor != "" {
			text += " · " + d.Vendor
		}
		res = append(res, store.Event{Time: now, Kind: "device", Title: "Новое устройство в сети", Text: text, MAC: d.MAC, Details: &store.EventDetails{Addr: d.IP}})
	}
	w.pending = pending
	return res, nil
}
