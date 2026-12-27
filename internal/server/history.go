package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nkartem/PacketPulse/internal/brand"
	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
)

const journalPage = 200

const (
	errNoHistory = "история недоступна: не удалось открыть базу"
	maxNameLen   = 64
)

var (
	errBadFilter = errors.New("фильтр журнала: proto tcp или udp, scope internet или lan, range hour, day или week, min число байт")
	errBadRange  = errors.New("range: нужен hour, day или week")
	errBadName   = errors.New("нужен JSON вида {mac, name}, имя не длиннее 64 символов")
	errBadType   = errors.New("нужен JSON вида {mac, type} с известным типом")
	errBadModel  = errors.New("впишите обозначение модели с буквами и цифрами, например QE55Q60B")
)

// journalQuery читает поиск и фильтры журнала:
// q=chrome&proto=tcp&scope=internet&open=1&range=hour&min=1048576
func journalQuery(r *http.Request) (store.JournalQuery, error) {
	v := r.URL.Query()
	q := store.JournalQuery{Search: v.Get("q"), Proto: v.Get("proto"), Scope: v.Get("scope"), OpenOnly: v.Get("open") == "1"}
	if !slices.Contains([]string{"", "tcp", "udp"}, q.Proto) || !slices.Contains([]string{"", "internet", "lan"}, q.Scope) {
		return q, errBadFilter
	}
	if key := v.Get("range"); key != "" {
		d, ok := journalRanges[key]
		if !ok {
			return q, errBadFilter
		}
		q.Since = time.Now().Add(-d)
	}
	if s := v.Get("min"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 {
			return q, errBadFilter
		}
		q.MinBytes = n
	}
	return q, nil
}

var journalRanges = map[string]time.Duration{"hour": time.Hour, "day": 24 * time.Hour, "week": 7 * 24 * time.Hour}

// historyRoutes добавляет API поверх базы: историю, журнал и события.
func historyRoutes(mux *http.ServeMux, c *collector.Collector, st *store.Store) {
	handle := func(pattern string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if st == nil {
				writeError(w, http.StatusServiceUnavailable, errNoHistory)
				return
			}
			v, err := f(r)
			switch {
			case errors.Is(err, errBadRange), errors.Is(err, errBadFilter), errors.Is(err, errBadName), errors.Is(err, errBadType), errors.Is(err, errBadModel):
				writeError(w, http.StatusBadRequest, err.Error())
			case err != nil:
				writeError(w, http.StatusInternalServerError, err.Error())
			default:
				writeJSON(w, v)
			}
		})
	}

	// /api/history?range=hour|day|week — трафик и программы по объёму, с app= только эта программа.
	handle("GET /api/history", func(r *http.Request) (any, error) {
		rng, ok := store.Ranges[r.URL.Query().Get("range")]
		if !ok {
			return nil, errBadRange
		}
		return st.History(time.Now(), rng, r.URL.Query().Get("app"))
	})
	// /api/journal?q=chrome&before=123 — соединения, новые сверху. Фильтры: journalQuery.
	handle("GET /api/journal", func(r *http.Request) (any, error) {
		q, err := journalQuery(r)
		if err != nil {
			return nil, err
		}
		q.Before, _ = strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		q.Limit = journalPage
		conns, err := st.Journal(q)
		for i := range conns {
			if conns[i].Site == "" {
				conns[i].Host = c.ReverseDNS(conns[i].RemoteAddr)
			}
			conns[i].Brand, conns[i].BrandBy = brand.OfServer(conns[i].Site, conns[i].Host, "")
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
	// /api/quality?range=hour|day|week — задержка и потери до роутера и интернета.
	handle("GET /api/quality", func(r *http.Request) (any, error) {
		rng, ok := store.Ranges[r.URL.Query().Get("range")]
		if !ok {
			return nil, errBadRange
		}
		h, err := st.QualityHistory(time.Now(), rng)
		return struct {
			store.QualityHistory
			Verdict collector.QualityVerdict `json:"verdict"`
		}{h, collector.Verdict(h.Recent.Router, h.Recent.Internet)}, err
	})
	// POST /api/lan/name {mac, name} — своё имя устройства, пустое удаляет.
	handle("POST /api/lan/name", func(r *http.Request) (any, error) {
		var v struct{ MAC, Name string }
		// Такой Content-Type чужой сайт без разрешения прислать не может.
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
			return nil, errBadName
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&v) != nil {
			return nil, errBadName
		}
		mac, ok := collector.ParseMAC(v.MAC)
		name := strings.TrimSpace(v.Name)
		if !ok || utf8.RuneCountInString(name) > maxNameLen {
			return nil, errBadName
		}
		if err := st.SetDeviceName(mac, name); err != nil {
			return nil, err
		}
		names, err := st.DeviceNames()
		if err == nil {
			c.SetDeviceNames(names)
		}
		return map[string]any{}, err
	})
	// POST /api/lan/type {mac, type} — тип устройства вручную, пустой сбрасывает.
	handle("POST /api/lan/type", func(r *http.Request) (any, error) {
		var v struct{ MAC, Type string }
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
			return nil, errBadType
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&v) != nil {
			return nil, errBadType
		}
		mac, ok := collector.ParseMAC(v.MAC)
		typ := strings.TrimSpace(v.Type)
		if !ok || !collector.ValidDeviceType(typ) {
			return nil, errBadType
		}
		if err := st.SetDeviceType(mac, typ); err != nil {
			return nil, err
		}
		types, err := st.DeviceTypes()
		if err == nil {
			c.SetDeviceTypes(types)
		}
		return map[string]any{}, err
	})
	// POST /api/lan/model {mac, model} — модель устройства вручную, пустая сбрасывает.
	handle("POST /api/lan/model", func(r *http.Request) (any, error) {
		var v struct{ MAC, Model string }
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
			return nil, errBadModel
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&v) != nil {
			return nil, errBadModel
		}
		mac, ok := collector.ParseMAC(v.MAC)
		model := strings.TrimSpace(v.Model)
		if !ok || !collector.ValidDeviceModel(model) {
			return nil, errBadModel
		}
		if err := st.SetDeviceModel(mac, model); err != nil {
			return nil, err
		}
		models, err := st.DeviceModels()
		if err == nil {
			c.SetDeviceModels(models)
		}
		return map[string]any{}, err
	})
}
