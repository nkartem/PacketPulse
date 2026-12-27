package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/nkartem/PacketPulse/internal/collector"
)

func processRoutes(mux *http.ServeMux, c *collector.Collector) {
	// /api/process?pid=123,456: что это за программы и кто их запустил.
	mux.HandleFunc("GET /api/process", func(w http.ResponseWriter, r *http.Request) {
		pids := pidList(r)
		if len(pids) == 0 {
			writeError(w, http.StatusBadRequest, "нужен параметр pid")
			return
		}
		cards, err := c.Processes(r.Context(), pids)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, cards)
	})
	mux.HandleFunc("GET /api/autostart", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, c.Autostart(r.Context()))
	})
}

// pidList читает pid=123,456, не больше 64. 0: соединения без известного хозяина.
func pidList(r *http.Request) (pids []int) {
	for _, s := range strings.Split(r.URL.Query().Get("pid"), ",") {
		if pid, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && pid >= 0 && len(pids) < 64 {
			pids = append(pids, pid)
		}
	}
	return pids
}
