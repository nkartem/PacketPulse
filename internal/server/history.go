package server

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
)

const journalPage = 200

var errBadRange = errors.New("range: нужен hour, day или week")

// historyRoutes добавляет API поверх базы: историю, журнал и события.
func historyRoutes(mux *http.ServeMux, c *collector.Collector, st *store.Store) {
	handle := func(pattern string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if st == nil {
				writeError(w, http.StatusServiceUnavailable, "история недоступна: не удалось открыть базу")
				return
			}
			v, err := f(r)
			switch {
			case errors.Is(err, errBadRange):
				writeError(w, http.StatusBadRequest, err.Error())
			case err != nil:
				writeError(w, http.StatusInternalServerError, err.Error())
			default:
				writeJSON(w, v)
			}
		})
	}

	// /api/history?range=hour|day|week — трафик и программы по объёму.
	handle("GET /api/history", func(r *http.Request) (any, error) {
		rng, ok := store.Ranges[r.URL.Query().Get("range")]
		if !ok {
			return nil, errBadRange
		}
		return st.History(time.Now(), rng)
	})
	// /api/journal?q=chrome&before=123 — соединения, новые сверху.
	handle("GET /api/journal", func(r *http.Request) (any, error) {
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		conns, err := st.Journal(store.JournalQuery{Search: r.URL.Query().Get("q"), Before: before, Limit: journalPage})
		for i := range conns {
			if conns[i].Site == "" {
				conns[i].Host = c.ReverseDNS(conns[i].RemoteAddr)
			}
		}
		return map[string]any{"connections": conns, "more": len(conns) == journalPage}, err
	})
	handle("GET /api/events", func(r *http.Request) (any, error) {
		events, unread, err := st.Events(100)
		return map[string]any{"events": events, "unread": unread}, err
	})
	handle("POST /api/events/read", func(r *http.Request) (any, error) {
		return map[string]any{}, st.MarkRead()
	})
}
