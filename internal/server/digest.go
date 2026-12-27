package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

// Ежедневная сводка: что изменилось в сети за сутки. Собирается только из
// того, что агент уже записал в базу, ничего нового в сети не запрашивает.
// Включается в окне «Настройки», по умолчанию выключена.

const (
	digestKey   = "digest"
	digestEvery = 30 * time.Second
	digestMax   = 50 // строк в одном разделе
	digestReach = 7 * 24 * time.Hour
	digestTime  = "20:00"
	digestWait  = 20 * time.Second
)

var (
	errBadDigest = errors.New("нужен JSON вида {on, time}, время в виде 20:00")
	errNoDigest  = errors.New("такой сводки нет: возможно, её уже удалила очистка")
)

// digestConf это настройка в базе.
type digestConf struct {
	On      bool   `json:"on"`
	Time    string `json:"time"`
	Changed int64  `json:"changed"` // когда меняли: прошедшее время того же дня не догоняем
	Sent    int64  `json:"sent"`    // конец прошлой сводки
}

type digestItem struct {
	Time  int64  `json:"time"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

type digestLink struct {
	App     string   `json:"app"`
	Host    string   `json:"host,omitempty"`
	Addr    string   `json:"addr"`
	Port    string   `json:"port"`
	Brand   string   `json:"brand,omitempty"`
	BrandBy string   `json:"brandBy,omitempty"`
	Bytes   uint64   `json:"bytes"`
	Reasons []reason `json:"reasons"`
}

// digest это одна сводка. Счётчики полные, а в списках не больше digestMax строк.
type digest struct {
	From      int64          `json:"from"`
	To        int64          `json:"to"`
	Rx        uint64         `json:"rx"`
	Tx        uint64         `json:"tx"`
	Offline   int            `json:"offline"` // сколько раз пропадал интернет
	Counts    map[string]int `json:"counts"`  // devices, ports, autostart, alerts, links
	Devices   []digestItem   `json:"devices"`
	Ports     []digestItem   `json:"ports"`
	Autostart []digestItem   `json:"autostart"`
	Alerts    []digestItem   `json:"alerts"`
	Links     []digestLink   `json:"links"`
}

// Digests собирает сводки и отправляет их по расписанию.
type Digests struct {
	c   *collector.Collector
	st  *store.Store
	src *findingSource
}

func NewDigests(c *collector.Collector, st *store.Store, s *wire.Session) *Digests {
	src := newFindingSource(c, st, s)
	src.wait = digestWait // сводку никто не торопит: дожидаемся проверки автозапуска
	return &Digests{c: c, st: st, src: src}
}

func (d *Digests) conf() (digestConf, error) {
	cf := digestConf{Time: digestTime}
	v, err := d.st.Setting(digestKey)
	if err != nil || v == "" {
		return cf, err
	}
	err = json.Unmarshal([]byte(v), &cf)
	return cf, err
}

func (d *Digests) save(cf digestConf) error {
	b, err := json.Marshal(cf)
	if err != nil {
		return err
	}
	return d.st.SetSetting(digestKey, string(b))
}

// parseClock понимает время вида 20:00.
func parseClock(s string) (h, m int, ok bool) {
	t, err := time.Parse("15:04", s)
	return t.Hour(), t.Minute(), err == nil && len(s) == 5
}

// lastSlot возвращает последний наступивший момент отправки.
func lastSlot(now time.Time, h, m int) time.Time {
	y, mon, day := now.Date()
	t := time.Date(y, mon, day, h, m, 0, 0, now.Location())
	if t.After(now) {
		t = time.Date(y, mon, day-1, h, m, 0, 0, now.Location())
	}
	return t
}

// due решает, пора ли отправить сводку, и с какого времени её собирать. Если
// Mac в назначенное время спал, сводка придёт, когда он проснётся.
func (cf digestConf) due(now time.Time) (from time.Time, ok bool) {
	h, m, good := parseClock(cf.Time)
	if !cf.On || !good || lastSlot(now, h, m).Unix() <= max(cf.Changed, cf.Sent) {
		return from, false
	}
	from = now.Add(-24 * time.Hour)
	// Без пропусков и повторов: продолжаем с конца прошлой сводки.
	if sent := time.Unix(cf.Sent, 0); cf.Sent > 0 && sent.Before(now) && now.Sub(sent) <= digestReach {
		from = sent
	}
	return from, true
}

// Run ждёт назначенного времени, пока жив ctx.
func (d *Digests) Run(ctx context.Context, emit func(store.Event)) {
	t := time.NewTicker(digestEvery)
	defer t.Stop()
	last := ""
	for {
		if err := d.tick(ctx, time.Now(), emit); err != nil && err.Error() != last {
			last = err.Error() // одну и ту же ошибку пишем один раз
			log.Printf("ежедневная сводка: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (d *Digests) tick(ctx context.Context, now time.Time, emit func(store.Event)) error {
	cf, err := d.conf()
	if err != nil {
		return err
	}
	from, ok := cf.due(now)
	if !ok {
		return nil
	}
	dg, err := d.build(ctx, from, now)
	if err != nil {
		return err
	}
	b, err := json.Marshal(dg)
	if err != nil {
		return err
	}
	if err := d.st.SaveDigest(now, b); err != nil {
		return err
	}
	// Пока собирали, настройку могли поменять: перечитываем, меняем только Sent.
	if cf, err = d.conf(); err != nil {
		return err
	}
	cf.Sent = now.Unix()
	if err := d.save(cf); err != nil {
		return err
	}
	emit(store.Event{Time: now, Kind: "digest", Title: "Ежедневная сводка", Text: dg.text()})
	return nil
}

func (d *Digests) build(ctx context.Context, from, to time.Time) (digest, error) {
	dg := digest{From: from.Unix(), To: to.Unix(), Counts: map[string]int{},
		Devices: []digestItem{}, Ports: []digestItem{}, Autostart: []digestItem{}, Alerts: []digestItem{}, Links: []digestLink{}}
	events, err := d.st.EventsBetween(from, to)
	if err != nil {
		return dg, err
	}
	if dg.Rx, dg.Tx, err = d.st.TrafficSum(from, to); err != nil {
		return dg, err
	}
	add := func(list *[]digestItem, key string, e store.Event) {
		if dg.Counts[key]++; len(*list) < digestMax {
			*list = append(*list, digestItem{e.Time.Unix(), e.Title, e.Text})
		}
	}
	for _, e := range events {
		switch e.Kind {
		case "device":
			add(&dg.Devices, "devices", e)
		case "port":
			add(&dg.Ports, "ports", e)
		case "autostart":
			add(&dg.Autostart, "autostart", e)
		case "suspicious", "vuln", "upload", "blocked":
			add(&dg.Alerts, "alerts", e)
		case "offline":
			dg.Offline++
		}
	}

	// Подозрительные связи: та же оценка, что на вкладке «Анализ», но без
	// запросов о владельцах адресов.
	rng := store.Range{Step: time.Minute, N: int(to.Sub(from)/time.Minute) + 1}
	flows, err := d.st.AnalyzeFlows(to, rng, "")
	if err != nil {
		return dg, err
	}
	a := buildAnalysis("", from.Unix(), flows, lookups{host: d.c.KnownHost})
	starts, err := d.st.ConnStarts(from)
	if err != nil {
		return dg, err
	}
	f, err := d.src.collect(ctx, from, true)
	if err != nil {
		return dg, err
	}
	f.beacons = collector.Beacons(starts)
	addSigns(&a, f)
	dg.Counts["links"] = a.Counts["suspicious"]
	for _, v := range a.Flows { // подозрительные идут первыми
		if v.Label != "suspicious" || len(dg.Links) == digestMax {
			break
		}
		dg.Links = append(dg.Links, digestLink{v.App, v.Host, v.Addr, v.Port, v.Brand, v.BrandBy, v.Rx + v.Tx, v.Reasons})
	}
	return dg, nil
}

// text это строка для уведомления: только то, что случилось.
func (dg digest) text() string {
	var parts []string
	for _, x := range []struct{ key, name string }{
		{"devices", "новых устройств"}, {"ports", "открылось портов"}, {"autostart", "изменений автозапуска"},
		{"alerts", "предупреждений"}, {"links", "подозрительных связей"},
	} {
		if n := dg.Counts[x.key]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", x.name, n))
		}
	}
	if len(parts) == 0 {
		return "Ничего нового: сеть работала как обычно"
	}
	return strings.Join(parts, " · ")
}

func digestRoutes(mux *http.ServeMux, d *Digests) {
	handle := func(pattern string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if d.st == nil {
				writeError(w, http.StatusServiceUnavailable, errNoHistory)
				return
			}
			switch v, err := f(r); {
			case errors.Is(err, errBadDigest):
				writeError(w, http.StatusBadRequest, err.Error())
			case errors.Is(err, errNoDigest):
				writeError(w, http.StatusNotFound, err.Error())
			case err != nil:
				writeError(w, http.StatusInternalServerError, err.Error())
			default:
				writeJSON(w, v)
			}
		})
	}
	state := func() (any, error) {
		cf, err := d.conf()
		if err != nil {
			return nil, err
		}
		list, err := d.st.Digests()
		return map[string]any{"on": cf.On, "time": cmp.Or(cf.Time, digestTime), "list": list}, err
	}
	// GET /api/digest — настройка и список сохранённых сводок.
	handle("GET /api/digest", func(*http.Request) (any, error) { return state() })
	// GET /api/digest/show?id=5 — сводка; без id: за последние сутки прямо сейчас.
	handle("GET /api/digest/show", func(r *http.Request) (any, error) {
		s := r.URL.Query().Get("id")
		if s == "" {
			now := time.Now()
			return d.build(r.Context(), now.Add(-24*time.Hour), now)
		}
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, errNoDigest
		}
		b, err := d.st.Digest(id)
		if err == nil && b == nil {
			err = errNoDigest
		}
		return json.RawMessage(b), err
	})
	// POST /api/digest {on, time} — включить, выключить, поменять время.
	handle("POST /api/digest", func(r *http.Request) (any, error) {
		var v struct {
			On   *bool  `json:"on"`
			Time string `json:"time"`
		}
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
			return nil, errBadDigest
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&v) != nil || v.On == nil {
			return nil, errBadDigest
		}
		if _, _, ok := parseClock(v.Time); !ok {
			return nil, errBadDigest
		}
		cf, err := d.conf()
		if err != nil {
			return nil, err
		}
		if cf.On != *v.On || cf.Time != v.Time {
			cf.On, cf.Time, cf.Changed = *v.On, v.Time, time.Now().Unix()
			if err := d.save(cf); err != nil {
				return nil, err
			}
		}
		return state()
	})
}
