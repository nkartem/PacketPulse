package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/nkartem/PacketPulse/internal/collector"
)

// domainRoutes: сводка по своему домену. Проверка идёт в интернет, поэтому
// только по кнопке (POST с JSON) и по одной за раз. Домен нигде не сохраняем.
func domainRoutes(mux *http.ServeMux) {
	busy := make(chan struct{}, 1)
	mux.HandleFunc("POST /api/domain", func(w http.ResponseWriter, r *http.Request) {
		var v struct {
			Domain   string `json:"domain"`
			Selector string `json:"selector"`
		}
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if ct != "application/json" || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&v) != nil {
			writeError(w, http.StatusBadRequest, "нужен JSON {domain}")
			return
		}
		select {
		case busy <- struct{}{}:
			defer func() { <-busy }()
		default:
			writeError(w, http.StatusTooManyRequests, "предыдущая проверка домена ещё идёт")
			return
		}
		rep, err := collector.CheckDomain(r.Context(), v.Domain, v.Selector)
		if err != nil {
			code := http.StatusBadGateway
			if errors.Is(err, collector.ErrDomainName) || errors.Is(err, collector.ErrDKIMName) {
				code = http.StatusBadRequest
			}
			writeError(w, code, err.Error())
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, rep)
	})
}
