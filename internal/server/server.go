// Package server отдаёт веб-интерфейс и API.
package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/packetpulse/packetpulse/internal/collector"
)

// NewAgent собирает HTTP-обработчик агента: API с данными и веб-интерфейс.
func NewAgent(c *collector.Collector, static fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.Snapshot())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.Handle("/", http.FileServerFS(static))
	return mux
}

// NewUI собирает обработчик для Docker-контейнера: отдаёт веб-интерфейс,
// а запросы /api/* проксирует агенту, который работает на хосте.
func NewUI(agentURL *url.URL, static fs.FS) http.Handler {
	proxy := httputil.NewSingleHostReverseProxy(agentURL)
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		json.NewEncoder(w).Encode(map[string]string{
			"error": "агент недоступен по адресу " + agentURL.String() + ": " + err.Error(),
		})
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", proxy)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.Handle("/", http.FileServerFS(static))
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}
