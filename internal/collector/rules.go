package collector

import (
	"cmp"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Правила уведомлений. В колокольчик и в журнал событий попадает всё, а
// правила решают только, показывать ли всплывающее уведомление macOS.

const (
	notifyKey = "notify" // настройка в базе

	NotifyAll     = "all"     // обо всём, кроме доверенных устройств
	NotifyUnknown = "unknown" // только о неизвестном и подозрительном
)

// ValidNotifyMode: такой режим есть.
func ValidNotifyMode(m string) bool { return m == NotifyAll || m == NotifyUnknown }

// NotifyMode читает режим уведомлений. Пока его не выбрали: обо всём.
func NotifyMode(st *store.Store) (string, error) {
	v, err := st.Setting(notifyKey)
	return cmp.Or(v, NotifyAll), err
}

func SetNotifyMode(st *store.Store, mode string) error { return st.SetSetting(notifyKey, mode) }

// loud решает, показать ли всплывающее уведомление. mark: пометка
// устройства, о котором событие.
func loud(e store.Event, mark, mode string) bool {
	switch {
	case e.Read:
		return false // запись только для журнала
	case e.Danger, mark == store.MarkBlocked:
		return true
	}
	switch e.Kind {
	case suspectKind, "vuln", "blocked":
		return true // опасное важнее доверия
	case "digest":
		return true // её включают отдельно
	}
	if mark == store.MarkTrusted {
		return false
	}
	if mode != NotifyUnknown {
		return true
	}
	switch e.Kind {
	case "device", "port", "upload", "autostart":
		return true
	}
	return false
}

// ---------- нежелательные устройства ----------

const blockedAway = 30 * time.Minute // столько не было в сети: следующее появление это новое событие

// blockedWatch сообщает, когда в сети появляется нежелательное устройство.
type blockedWatch struct {
	seen map[string]time.Time // MAC -> когда видели в сети
}

// newBlockedWatch помнит недавние события: перезапуск агента их не повторяет.
func newBlockedWatch(st *store.Store, now time.Time) blockedWatch {
	w := blockedWatch{seen: map[string]time.Time{}}
	events, err := st.EventLog(now.Add(-blockedAway), 0, 1000)
	logErr("нежелательные устройства", err)
	for _, e := range events {
		if e.Kind == "blocked" && w.seen[e.MAC].Before(e.Time) {
			w.seen[e.MAC] = e.Time
		}
	}
	return w
}

func (w *blockedWatch) check(now time.Time, lan LANInfo) []store.Event {
	if w.seen == nil {
		w.seen = map[string]time.Time{}
	}
	forget(w.seen, now, blockedAway)
	var res []store.Event
	for _, d := range lan.Devices {
		if d.Mark != store.MarkBlocked || !d.Online || d.MAC == "" {
			continue
		}
		if _, ok := w.seen[d.MAC]; !ok {
			res = append(res, store.Event{Time: now, Kind: "blocked", Title: "Нежелательное устройство в сети", Text: deviceLabel(d), MAC: d.MAC,
				Details: &store.EventDetails{Addr: d.IP}})
		}
		w.seen[d.MAC] = now
	}
	return res
}
