package server

import (
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"github.com/nkartem/PacketPulse/internal/brand"
	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

// Разбор трафика этого Mac: берём соединения за отрезок, помечаем каждый поток
// как обычный / требующий внимания / подозрительный с понятными причинами и
// собираем сводки для графиков. Правила простые и объяснимые, без «магии».

type reason struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

type flowView struct {
	App     string   `json:"app"`
	Host    string   `json:"host,omitempty"`
	Addr    string   `json:"addr"`
	Port    string   `json:"port"`
	Proto   string   `json:"proto"`
	Scope   string   `json:"scope"`
	Brand   string   `json:"brand,omitempty"`   // известный сервис: YouTube, Steam
	BrandBy string   `json:"brandBy,omitempty"` // site: по имени сайта, owner: по владельцу адреса, ptr: по обратному DNS
	Country string   `json:"country,omitempty"`
	ASName  string   `json:"asName,omitempty"`
	Rx      uint64   `json:"rx"`
	Tx      uint64   `json:"tx"`
	Count   int      `json:"count"`
	Last    int64    `json:"last"`
	Label   string   `json:"label"` // normal | standard | suspicious
	Reasons []reason `json:"reasons"`
}

type nameTotal struct {
	Name  string `json:"name"`
	Bytes uint64 `json:"bytes"`
}

type analysis struct {
	Range   string             `json:"range"`
	Device  string             `json:"device,omitempty"`
	Start   int64              `json:"start"`
	Counts  map[string]int     `json:"counts"`
	Flows   []flowView         `json:"flows"`
	Apps    []nameTotal        `json:"apps"`
	Brands  []nameTotal        `json:"brands"`
	Lands   []nameTotal        `json:"countries"`
	Beacons []collector.Beacon `json:"beacons"`
	TotalRx uint64             `json:"totalRx"`
	TotalTx uint64             `json:"totalTx"`
}

func analysisRoutes(mux *http.ServeMux, c *collector.Collector, st *store.Store, ws *wire.Session) {
	if st == nil {
		return
	}
	src := newFindingSource(c, st, ws)
	// GET /api/analysis/devices — устройства, по которым есть сохранённый трафик.
	mux.HandleFunc("GET /api/analysis/devices", func(w http.ResponseWriter, r *http.Request) {
		macs, err := st.DevicesWithFlows()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "не удалось получить список устройств")
			return
		}
		type dev struct {
			MAC  string `json:"mac"`
			IP   string `json:"ip,omitempty"`
			Name string `json:"name,omitempty"`
		}
		byMAC := map[string]collector.Device{}
		for _, d := range c.LAN().Devices {
			byMAC[d.MAC] = d
		}
		out := []dev{}
		for _, m := range macs {
			d := dev{MAC: m}
			if ld, ok := byMAC[m]; ok {
				d.IP = ld.IP
				d.Name = ld.Custom
				if d.Name == "" {
					d.Name = ld.Hostname
				}
			}
			out = append(out, d)
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /api/analysis", func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Query().Get("range")
		rng, ok := store.Ranges[key]
		if !ok {
			key, rng = "day", store.Ranges["day"]
		}
		now := time.Now()
		dev, app := r.URL.Query().Get("device"), r.URL.Query().Get("app") // app: только эта программа
		var flows []store.Flow
		var err error
		if dev != "" {
			flows, err = st.AnalyzeDeviceFlows(dev, now, rng)
		} else {
			flows, err = st.AnalyzeFlows(now, rng, app)
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "не удалось разобрать трафик")
			return
		}
		a := buildAnalysis(key, rng.Start(now), flows, lookups{asn: collector.LookupASN, host: c.KnownHost})
		a.Device = dev
		a.Beacons = []collector.Beacon{}
		if dev == "" { // у чужих устройств начала соединений не видны
			starts, err := st.ConnStarts(time.Unix(rng.Start(now), 0))
			if err != nil {
				writeError(w, http.StatusInternalServerError, "не удалось разобрать трафик")
				return
			}
			for _, b := range collector.Beacons(starts) {
				if app == "" || b.App == app {
					a.Beacons = append(a.Beacons, b)
				}
			}
		}
		f, err := src.collect(r.Context(), time.Unix(rng.Start(now), 0), dev == "")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "не удалось разобрать трафик")
			return
		}
		f.beacons = a.Beacons
		addSigns(&a, f)
		writeJSON(w, a)
	})
}

// lookups: откуда брать владельца адреса и имя сервера. asn спрашивает DNS,
// поэтому сводка по расписанию обходится без него; host только вспоминает то,
// что агент уже узнал.
type lookups struct {
	asn  func(ip string) collector.IPInfo
	host func(ip string) string
}

func buildAnalysis(key string, start int64, flows []store.Flow, look lookups) analysis {
	a := analysis{Range: key, Start: start, Counts: map[string]int{"normal": 0, "standard": 0, "suspicious": 0}, Flows: []flowView{}}
	winStart := time.Unix(start, 0)
	apps := map[string]uint64{}
	lands := map[string]uint64{}
	brands := map[string]uint64{}
	resolved := 0
	for _, f := range flows {
		port, _ := strconv.Atoi(f.Port)
		scope := "internet"
		if a4, err := netip.ParseAddr(f.Addr); err == nil {
			if a4.IsPrivate() || a4.IsLoopback() || a4.IsLinkLocalUnicast() {
				scope = "lan"
			}
		}
		v := flowView{
			App: f.App, Host: f.Site, Addr: f.Addr, Port: f.Port, Proto: f.Proto,
			Scope: scope, Rx: f.Rx, Tx: f.Tx, Count: f.Count, Last: f.Last.Unix(),
		}
		// страну и сеть смотрим только для интернета и только у крупных потоков (экономим запросы)
		if scope == "internet" && look.asn != nil && resolved < 40 && (f.Rx+f.Tx) > 64*1024 {
			if info := look.asn(f.Addr); info.ASN != "" {
				v.Country, v.ASName = info.ASCountry, info.ASName
				resolved++
			}
		}
		if scope == "internet" {
			ptr := ""
			if f.Site == "" && look.host != nil {
				ptr = look.host(f.Addr)
			}
			v.Brand, v.BrandBy = brand.OfServer(f.Site, ptr, v.ASName)
			if v.BrandBy != brand.ByPTR { // непроверенному имени в итогах не место
				brands[v.Brand] += f.Rx + f.Tx
			}
		}
		v.Label, v.Reasons = classify(f, port, scope, winStart)
		a.Counts[v.Label]++
		apps[f.App] += f.Rx + f.Tx
		if v.Country != "" {
			lands[v.Country] += f.Rx + f.Tx
		}
		a.TotalRx += f.Rx
		a.TotalTx += f.Tx
		a.Flows = append(a.Flows, v)
	}
	sortFlows(a.Flows) // подозрительные и требующие внимания наверх
	a.Apps = topNames(apps, 8)
	a.Lands = topNames(lands, 8)
	a.Brands = topNames(brands, 8)
	return a
}

func classify(f store.Flow, port int, scope string, winStart time.Time) (string, []reason) {
	var rs []reason
	newDest := scope == "internet" && !f.FirstEver.IsZero() && !f.FirstEver.Before(winStart)
	if newDest {
		rs = append(rs, reason{"new", "Новый адресат — раньше это устройство к нему не ходило"})
	}
	risky := false
	if scope == "internet" {
		if txt, bad := collector.RiskyPorts[port]; bad {
			rs = append(rs, reason{"risky", "Небезопасный порт: " + txt})
			risky = true
		} else if port > 0 && !collector.CommonPorts[port] {
			rs = append(rs, reason{"port", "Необычный порт " + strconv.Itoa(port)})
		}
	}
	bigUp := f.Tx > 100*1024*1024
	if bigUp {
		rs = append(rs, reason{"upload", "Крупная отправка данных: " + humanBytes(f.Tx)})
	}
	beacon := f.Count >= 20
	if beacon {
		rs = append(rs, reason{"beacon", "Частые повторяющиеся соединения (" + strconv.Itoa(f.Count) + ")"})
	}

	switch {
	case risky,
		newDest && bigUp,
		newDest && port > 0 && !collector.CommonPorts[port] && scope == "internet",
		beacon && newDest:
		return "suspicious", rs
	case len(rs) > 0:
		return "standard", rs
	default:
		return "normal", []reason{{"ok", "Известный адресат на обычном порту"}}
	}
}

func topNames(m map[string]uint64, n int) []nameTotal {
	out := make([]nameTotal, 0, len(m))
	for k, v := range m {
		if k == "" {
			continue
		}
		out = append(out, nameTotal{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func humanBytes(b uint64) string {
	const u = 1024
	if b < u {
		return strconv.FormatUint(b, 10) + " Б"
	}
	exp, n := 0, b
	for n >= u*u {
		n /= u
		exp++
	}
	units := []string{"КБ", "МБ", "ГБ", "ТБ"}
	val := float64(b) / float64(uint64(1)<<(10*(exp+1)))
	return strconv.FormatFloat(val, 'f', 1, 64) + " " + units[exp]
}
