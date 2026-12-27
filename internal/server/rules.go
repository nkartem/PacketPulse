package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
)

// Журнал событий, пометки устройств, правила уведомлений и тест скорости.

const (
	eventLogMax  = 5000 // столько последних событий отдаём странице
	eventDoneMax = 200  // столько событий можно убрать с главного экрана за раз
)

var (
	errBadDays  = errors.New("days: нужно число от 1 до 31")
	errBadEvent = errors.New("id: нужен номер события")
	errBadDone  = errors.New("нужен JSON вида {ids}: от 1 до 200 номеров событий")
	errBadMark  = errors.New("нужен JSON вида {mac, mark}, mark: trusted, blocked или пусто")
	errBadMode  = errors.New("нужен JSON вида {mode}, mode: all или unknown")
	errBadEvery = errors.New("нужен JSON вида {every}: 0, 6, 12 или 24 часа")
)

// jsonBody читает тело запроса. Только application/json: такой запрос чужой
// сайт без разрешения прислать не может.
func jsonBody(r *http.Request, v any) bool {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return ct == "application/json" && json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(v) == nil
}

// eventDevice: что сейчас известно об устройстве из события.
type eventDevice struct {
	Name string `json:"name,omitempty"`
	Mark string `json:"mark,omitempty"`
}

// rulesRoutes: lan отдаёт список устройств, это c.LAN или подмена в тесте.
func rulesRoutes(mux *http.ServeMux, c *collector.Collector, st *store.Store, lan func() collector.LANInfo) {
	handle := func(pattern string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if st == nil {
				writeError(w, http.StatusServiceUnavailable, errNoHistory)
				return
			}
			v, err := f(r)
			switch {
			case slices.Contains([]error{errBadDays, errBadEvent, errBadDone, errBadMark, errBadMode, errBadEvery, errNeedJSON}, err):
				writeError(w, http.StatusBadRequest, err.Error())
			case errors.Is(err, store.ErrNoEvent):
				writeError(w, http.StatusNotFound, err.Error())
			case errors.Is(err, collector.ErrSpeedBusy):
				writeError(w, http.StatusConflict, err.Error())
			case err != nil:
				writeError(w, http.StatusInternalServerError, err.Error())
			default:
				writeJSON(w, v)
			}
		})
	}

	// GET /api/events/log?days=7&after=123 — события, новые сверху. after:
	// только те, что новее этой записи. Ищет и фильтрует сама страница:
	// в английском режиме текст событий переводит она.
	handle("GET /api/events/log", func(r *http.Request) (any, error) {
		days, err := strconv.Atoi(r.URL.Query().Get("days"))
		if err != nil || days < 1 || days > 31 {
			return nil, errBadDays
		}
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		events, err := st.EventLog(time.Now().AddDate(0, 0, -days), after, eventLogMax)
		if err != nil {
			return nil, err
		}
		marks, err := st.DeviceMarks()
		if err != nil {
			return nil, err
		}
		names, err := st.DeviceNames()
		devices := map[string]eventDevice{}
		for mac, m := range marks {
			devices[mac] = eventDevice{names[mac], m}
		}
		for mac, n := range names {
			devices[mac] = eventDevice{n, marks[mac]}
		}
		return map[string]any{"events": events, "devices": devices, "max": eventLogMax}, err
	})

	// GET /api/events/item?id=123 — одно событие с подробностями.
	handle("GET /api/events/item", func(r *http.Request) (any, error) {
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			return nil, errBadEvent
		}
		return eventInfo(st, lan(), c.ReverseDNS, id)
	})

	// POST /api/events/done {ids} — с этими событиями разобрались, убрать с главного экрана.
	handle("POST /api/events/done", func(r *http.Request) (any, error) {
		var v struct{ IDs []int64 }
		if !jsonBody(r, &v) || len(v.IDs) == 0 || len(v.IDs) > eventDoneMax {
			return nil, errBadDone
		}
		return map[string]any{}, st.MarkDone(v.IDs)
	})

	reload := func() error {
		marks, err := st.DeviceMarks()
		if err == nil {
			c.SetDeviceMarks(marks)
		}
		return err
	}
	// POST /api/lan/mark {mac, mark} — доверенное (trusted), нежелательное (blocked) или без пометки.
	handle("POST /api/lan/mark", func(r *http.Request) (any, error) {
		var v struct{ MAC, Mark string }
		if !jsonBody(r, &v) {
			return nil, errBadMark
		}
		mac, ok := collector.ParseMAC(v.MAC)
		if !ok || !store.ValidMark(v.Mark) {
			return nil, errBadMark
		}
		if err := st.SetDeviceMark(mac, v.Mark); err != nil {
			return nil, err
		}
		return map[string]any{}, reload()
	})
	// POST /api/lan/mark/online {} — доверять всем, кто сейчас в сети и без пометки.
	handle("POST /api/lan/mark/online", func(r *http.Request) (any, error) {
		if !jsonBody(r, &struct{}{}) {
			return nil, errNeedJSON
		}
		n, err := st.TrustDevices(unmarked(lan()))
		if err != nil {
			return nil, err
		}
		return map[string]any{"marked": n}, reload()
	})

	rules := func() (any, error) {
		mode, err := collector.NotifyMode(st)
		if err != nil {
			return nil, err
		}
		marks, err := st.DeviceMarks()
		count := map[string]int{}
		for _, m := range marks {
			count[m]++
		}
		return map[string]any{"mode": mode, "trusted": count[store.MarkTrusted], "blocked": count[store.MarkBlocked], "unmarked": len(unmarked(lan()))}, err
	}
	// GET и POST /api/notify {mode} — о чём показывать уведомления macOS.
	handle("GET /api/notify", func(*http.Request) (any, error) { return rules() })
	handle("POST /api/notify", func(r *http.Request) (any, error) {
		var v struct{ Mode string }
		if !jsonBody(r, &v) || !collector.ValidNotifyMode(v.Mode) {
			return nil, errBadMode
		}
		if err := collector.SetNotifyMode(st, v.Mode); err != nil {
			return nil, err
		}
		return rules()
	})

	speed := func() (any, error) {
		cf, err := collector.ReadSpeedConf(st)
		if err != nil {
			return nil, err
		}
		tests, err := st.Speeds(100)
		var last time.Time
		if len(tests) > 0 {
			last = tests[0].At
		}
		res := map[string]any{"status": c.Speed(), "tests": tests, "every": cf.Every, "maxMB": collector.SpeedMaxMB()}
		if next := cf.Next(last); !next.IsZero() {
			res["next"] = next
		}
		return res, err
	}
	// GET /api/speed — ход теста скорости, прошлые тесты и расписание.
	handle("GET /api/speed", func(*http.Request) (any, error) { return speed() })
	// POST /api/speed {every} — раз в сколько часов запускать самому, 0: никогда.
	handle("POST /api/speed", func(r *http.Request) (any, error) {
		var v struct{ Every *int }
		if !jsonBody(r, &v) || v.Every == nil || !collector.ValidSpeedEvery(*v.Every) {
			return nil, errBadEvery
		}
		cf, err := collector.ReadSpeedConf(st)
		if err != nil {
			return nil, err
		}
		if cf.Every != *v.Every {
			if err := collector.SaveSpeedConf(st, collector.SpeedConf{Every: *v.Every, Changed: time.Now().Unix()}); err != nil {
				return nil, err
			}
		}
		return speed()
	})
	// POST /api/speed/run {} — начать тест сейчас.
	handle("POST /api/speed/run", func(r *http.Request) (any, error) {
		if !jsonBody(r, &struct{}{}) {
			return nil, errNeedJSON
		}
		if err := c.StartSpeed(false); err != nil {
			return nil, err
		}
		return speed()
	})
}

// unmarked: устройства в сети, у которых ещё нет пометки.
func unmarked(lan collector.LANInfo) []string {
	res := []string{}
	for _, d := range lan.Devices {
		if d.Online && !d.IsSelf && d.MAC != "" && d.Mark == "" {
			res = append(res, d.MAC)
		}
	}
	return res
}
