package server

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"

	"github.com/nkartem/PacketPulse/internal/collector"
)

// checkRoutes: проверка портов и уязвимостей устройства локальной сети.
func checkRoutes(mux *http.ServeMux, c *collector.Collector) {
	reply := func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, v)
	}
	// Такой Content-Type чужой сайт без разрешения прислать не может.
	body := func(w http.ResponseWriter, r *http.Request, v any) bool {
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if ct != "application/json" || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(v) != nil {
			writeError(w, http.StatusBadRequest, "нужен JSON")
			return false
		}
		return true
	}
	// GET /api/lan/check?ip= — результаты и ход проверки.
	mux.HandleFunc("GET /api/lan/check", func(w http.ResponseWriter, r *http.Request) {
		st, err := c.CheckStatus(r.URL.Query().Get("ip"))
		reply(w, st, err)
	})
	// GET /api/lan/fixes — что исправить первым, по всем устройствам.
	mux.HandleFunc("GET /api/lan/fixes", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, c.Fixes()) })
	// POST /api/lan/check {ip, what: ports|full|vulns|audit|stop} — проверить или остановить.
	mux.HandleFunc("POST /api/lan/check", func(w http.ResponseWriter, r *http.Request) {
		var v struct{ IP, What string }
		if !body(w, r, &v) {
			return
		}
		st, err := c.CheckDevice(v.IP, v.What)
		reply(w, st, err)
	})
	// GET /api/wifi/router — модель, прошивка и известные уязвимости роутера.
	mux.HandleFunc("GET /api/wifi/router", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, c.WiFiRouter()) })
	// POST /api/wifi/trust {ssid, bssid} — эта точка доступа своя.
	mux.HandleFunc("POST /api/wifi/trust", func(w http.ResponseWriter, r *http.Request) {
		var v struct{ SSID, BSSID string }
		if !body(w, r, &v) {
			return
		}
		reply(w, map[string]any{"ok": true}, c.TrustWiFi(v.SSID, v.BSSID))
	})
	// POST /api/lan/autocheck {on} — автоматическая проверка в этой сети.
	mux.HandleFunc("POST /api/lan/autocheck", func(w http.ResponseWriter, r *http.Request) {
		var v struct{ On *bool }
		if !body(w, r, &v) {
			return
		}
		if v.On == nil {
			writeError(w, http.StatusBadRequest, "нужен JSON")
			return
		}
		reply(w, map[string]any{"on": *v.On}, c.SetAutoCheck(*v.On))
	})
}
