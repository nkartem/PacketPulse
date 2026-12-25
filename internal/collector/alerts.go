package collector

import (
	"cmp"
	"fmt"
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
			return &store.Event{Time: now, Kind: "offline", Title: "Пропал интернет", Text: "Нет ответа с " + w.since.Format("15:04:05")}
		}
		return nil
	}
	lost := w.wasOnline && w.fails >= offlineAfter
	since := w.since
	w.wasOnline, w.fails = true, 0
	if !lost {
		return nil
	}
	return &store.Event{Time: now, Kind: "online", Title: "Интернет снова работает", Text: "Связи не было " + humanDuration(now.Sub(since))}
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

type uploadWatch struct {
	sent  map[string]map[time.Time]uint64 // программа -> минута -> байты в интернет
	muted map[string]time.Time
}

func newUploadWatch() *uploadWatch {
	return &uploadWatch{sent: map[string]map[time.Time]uint64{}, muted: map[string]time.Time{}}
}

func (u *uploadWatch) add(rows []store.Traffic) {
	for _, r := range rows {
		if r.TxInet == 0 {
			continue
		}
		if u.sent[r.App] == nil {
			u.sent[r.App] = map[time.Time]uint64{}
		}
		u.sent[r.App][r.Minute] += r.TxInet
	}
}

// check сравнивает отправку за последние 10 минут с обычной для программы.
func (u *uploadWatch) check(now time.Time, typical func(app string) float64) []store.Event {
	var res []store.Event
	for app, minutes := range u.sent {
		var sum uint64
		for m, n := range minutes {
			if now.Sub(m) >= uploadWindow {
				delete(minutes, m)
				continue
			}
			sum += n
		}
		if len(minutes) == 0 {
			delete(u.sent, app)
		}
		if sum < uploadMin || now.Before(u.muted[app]) {
			continue
		}
		usual := typical(app)
		if float64(sum) < uploadFactor*usual {
			continue
		}
		u.muted[app] = now.Add(uploadQuiet)
		text := fmt.Sprintf("%s: %s за 10 минут", app, humanBytes(float64(sum)))
		if usual > 0 {
			text += ", обычно около " + humanBytes(usual)
		}
		res = append(res, store.Event{Time: now, Kind: "upload", Title: "Необычно большая отправка", Text: text})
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
		res = append(res, store.Event{Time: now, Kind: "device", Title: "Новое устройство в сети", Text: text, MAC: d.MAC})
	}
	w.pending = pending
	return res, nil
}
