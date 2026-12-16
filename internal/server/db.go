package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

const maxCleanDays = 3650

var (
	errBadClean = errors.New("нужен JSON {tables, days, vacuum, confirm: true}: tables из списка очищаемых таблиц, days от 0 до 3650")
	errNeedJSON = errors.New("нужен запрос с Content-Type: application/json")
)

// dbRoutes: окно «Управление БД» (шестерёнка в шапке).
func dbRoutes(mux *http.ServeMux, st *store.Store) {
	handle := func(pattern string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if st == nil {
				writeError(w, http.StatusServiceUnavailable, errNoHistory)
				return
			}
			v, err := f(r)
			switch {
			case errors.Is(err, errBadClean), errors.Is(err, errNeedJSON), errors.Is(err, store.ErrBadKind):
				writeError(w, http.StatusBadRequest, err.Error())
			case err != nil:
				writeError(w, http.StatusInternalServerError, err.Error())
			default:
				writeJSON(w, v)
			}
		})
	}

	// GET /api/db — где лежит база, сколько весит, таблицы и колонки.
	handle("GET /api/db", func(r *http.Request) (any, error) { return st.Info() })

	// GET /api/db/clean?tables=conns,traffic&days=7 — что удалит очистка (ничего не удаляет).
	handle("GET /api/db/clean", func(r *http.Request) (any, error) {
		q := r.URL.Query()
		days, err := strconv.Atoi(q.Get("days"))
		if err != nil || days < 0 || days > maxCleanDays {
			return nil, errBadClean
		}
		var tables []string
		for _, t := range strings.Split(q.Get("tables"), ",") {
			if t = strings.TrimSpace(t); t != "" {
				tables = append(tables, t)
			}
		}
		return st.PlanClean(tables, days, time.Now())
	})

	// POST /api/db/clean {tables, days, vacuum, confirm} — удалить. Только JSON:
	// чужой сайт не может прислать его без разрешения CORS, а агент его не даёт.
	// confirm защищает от случайного вызова: интерфейс ставит его после подтверждения.
	handle("POST /api/db/clean", func(r *http.Request) (any, error) {
		var v struct {
			Tables  []string `json:"tables"`
			Days    int      `json:"days"`
			Vacuum  bool     `json:"vacuum"`
			Confirm bool     `json:"confirm"`
		}
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
			return nil, errBadClean
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&v) != nil || !v.Confirm || v.Days < 0 || v.Days > maxCleanDays {
			return nil, errBadClean
		}
		return st.Clean(v.Tables, v.Days, v.Vacuum, time.Now())
	})

	// POST /api/db/vacuum — сжать файл, ничего не удаляя.
	handle("POST /api/db/vacuum", func(r *http.Request) (any, error) {
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
			return nil, errNeedJSON
		}
		before := st.Size()
		if err := st.Vacuum(); err != nil {
			return nil, err
		}
		return map[string]int64{"sizeBefore": before, "sizeAfter": st.Size()}, nil
	})
}
