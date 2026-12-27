// Package server отдаёт веб-интерфейс и API.
package server

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/nkartem/PacketPulse/internal/brand"
	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/phone"
	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

// NewAgent собирает HTTP-обработчик агента: API с данными и веб-интерфейс.
// API отвечает только тем, кто знает token. st и ph могут быть nil: без
// истории и без уведомлений на телефон.
func NewAgent(c *collector.Collector, st *store.Store, ph *phone.Service, static fs.FS, token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.Snapshot())
	})
	historyRoutes(mux, c, st)
	rulesRoutes(mux, c, st, c.LAN)
	phoneRoutes(mux, ph)
	exportRoutes(mux, st)
	analysisRoutes(mux, c, st, wire.Default)
	digestRoutes(mux, NewDigests(c, st, wire.Default))
	checkRoutes(mux, c)
	processRoutes(mux, c)
	dbRoutes(mux, st)
	wireRoutes(mux, wire.Default)
	// Камера, микрофон и аудио/видеопотоки по сети.
	mux.HandleFunc("GET /api/media", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.Media())
	})
	mux.HandleFunc("GET /api/wifi", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.WiFi())
	})
	// /api/connections?pid=123,456 — соединения выбранных процессов.
	mux.HandleFunc("GET /api/connections", func(w http.ResponseWriter, r *http.Request) {
		pids := pidList(r)
		if len(pids) == 0 {
			http.Error(w, "нужен параметр pid", http.StatusBadRequest)
			return
		}
		writeJSON(w, c.Connections(pids))
	})
	// /api/packets?proto=tcp4&laddr=..&lport=..&raddr=..&rport=..&dir=in|out
	mux.HandleFunc("GET /api/packets", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, collector.Packets(packetQuery(r)))
	})
	// /api/app/packets?app=Safari — последние перехваченные пакеты программы.
	mux.HandleFunc("GET /api/app/packets", func(w http.ResponseWriter, r *http.Request) {
		res := collector.AppPackets(r.URL.Query().Get("app"))
		for i := range res.Conns {
			n := &res.Conns[i]
			if n.Site == "" {
				n.Host = c.KnownHost(n.RemoteAddr)
			}
			if n.Scope == "internet" {
				n.Brand, n.BrandBy = brand.OfServer(n.Site, n.Host, "")
			}
		}
		writeJSON(w, res)
	})
	// /api/ipinfo?ip=1.2.3.4 — кому принадлежит адрес (RDAP, ASN, DNS).
	mux.HandleFunc("GET /api/ipinfo", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, collector.LookupIP(r.URL.Query().Get("ip")))
	})
	// /api/lan — живой список устройств; сам запускает поиск раз в 5 минут.
	mux.HandleFunc("GET /api/lan", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.LANAuto())
	})
	// /api/lan/packets?ip= — что устройство шлёт Mac (без ip: лента всей сети).
	mux.HandleFunc("GET /api/lan/packets", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, collector.LANPackets(r.URL.Query().Get("ip"), 200))
	})
	// POST /api/lan/scan — найти устройства прямо сейчас.
	mux.HandleFunc("POST /api/lan/scan", func(w http.ResponseWriter, r *http.Request) {
		if !jsonBody(r, &struct{}{}) {
			writeError(w, http.StatusBadRequest, errNeedJSON.Error())
			return
		}
		started := c.ScanLAN()
		info := c.LAN()
		writeJSON(w, map[string]any{"started": started, "lan": info})
	})
	// GET /api/lan/watch?ip= — состояние перехвата трафика устройства.
	mux.HandleFunc("GET /api/lan/watch", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.WatchStatusFor(r.URL.Query().Get("ip")))
	})
	// POST /api/lan/watch {ip, on} — включить/выключить перехват (вариант B).
	mux.HandleFunc("POST /api/lan/watch", func(w http.ResponseWriter, r *http.Request) {
		var v struct {
			IP string `json:"ip"`
			On bool   `json:"on"`
		}
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
			writeError(w, http.StatusBadRequest, "нужен JSON {ip, on}")
			return
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&v) != nil || v.IP == "" {
			writeError(w, http.StatusBadRequest, "нужен JSON {ip, on}")
			return
		}
		if v.On {
			writeJSON(w, c.WatchStart(v.IP))
		} else {
			writeJSON(w, c.WatchStop(v.IP))
		}
	})
	// /api/share — раздаёт ли Mac интернет и кто к нему подключён.
	mux.HandleFunc("GET /api/share", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.Share())
	})
	mux.HandleFunc("GET /api/router", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.Router())
	})
	mux.HandleFunc("GET /api/isp", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.ISP())
	})
	mux.HandleFunc("GET /api/iface", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.IfaceDetail(r.URL.Query().Get("name")))
	})
	mux.HandleFunc("GET /api/firewall", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.Firewall())
	})
	// /api/password/range?prefix= — хеши утёкших паролей с таким началом.
	mux.HandleFunc("GET /api/password/range", func(w http.ResponseWriter, r *http.Request) {
		hashes, err := collector.PwnedRange(r.Context(), r.URL.Query().Get("prefix"))
		if err != nil {
			code := http.StatusBadGateway
			if errors.Is(err, collector.ErrPwnedPrefix) {
				code = http.StatusBadRequest
			}
			writeError(w, code, err.Error())
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, map[string]any{"hashes": hashes})
	})
	domainRoutes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.Handle("/", http.FileServerFS(static))
	return guardHost(guardSite(guardToken(mux, token)))
}

// NewUI собирает обработчик для Docker-контейнера: отдаёт веб-интерфейс,
// а запросы /api/* проксирует агенту, который работает на хосте, и
// подписывает их токеном.
func NewUI(agentURL *url.URL, static fs.FS, token string) http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(agentURL)
			r.Out.Header.Del("Authorization")
			if token != "" {
				r.Out.Header.Set("Authorization", "Bearer "+token)
			}
		},
		// Свои заголовки защиты уже стоят, вторые от агента не нужны.
		ModifyResponse: func(r *http.Response) error {
			for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy"} {
				r.Header.Del(h)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeError(w, http.StatusBadGateway, "агент недоступен по адресу "+agentURL.String()+": "+err.Error())
		},
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", proxy)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.Handle("/", http.FileServerFS(static))
	return guardHost(guardSite(mux))
}

func packetQuery(r *http.Request) collector.PacketQuery {
	q := r.URL.Query()
	return collector.PacketQuery{
		Proto: q.Get("proto"), LocalAddr: q.Get("laddr"), LocalPort: q.Get("lport"),
		RemoteAddr: q.Get("raddr"), RemotePort: q.Get("rport"), Dir: q.Get("dir"),
	}
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}
