package server

import (
	"bytes"
	"encoding/csv"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
)

const csvTime = "2006-01-02 15:04:05" // такой вид понимают Excel и Numbers

// historyCSV: трафик по времени и программам за отрезок.
func historyCSV(st *store.Store, r *http.Request) ([][]string, error) {
	rng, ok := store.Ranges[r.URL.Query().Get("range")]
	if !ok {
		return nil, errBadRange
	}
	rows, err := st.TrafficRows(time.Now(), rng)
	res := [][]string{{"time", "app", "bytes_in", "bytes_out"}}
	for _, t := range rows {
		res = append(res, []string{t.Minute.Format(csvTime), cell(t.App), utoa(t.Rx), utoa(t.Tx)})
	}
	return res, err
}

// journalCSV: все записи журнала, которые подходят под поиск.
func journalCSV(st *store.Store, r *http.Request) ([][]string, error) {
	q, err := journalQuery(r)
	if err != nil {
		return nil, err
	}
	q.Limit = store.NoLimit
	conns, err := st.Journal(q)
	res := [][]string{{"started", "last_seen", "app", "process", "pid", "protocol", "site", "remote_ip", "remote_port", "interface", "bytes_in", "bytes_out", "open"}}
	for _, c := range conns {
		res = append(res, []string{c.First.Format(csvTime), c.Last.Format(csvTime), cell(c.App), cell(c.Process), strconv.Itoa(c.PID),
			cell(c.Proto), cell(c.Site), cell(c.RemoteAddr), cell(c.RemotePort), cell(c.Interface), utoa(c.Rx), utoa(c.Tx), strconv.FormatBool(c.Open)})
	}
	return res, err
}

func utoa(n uint64) string { return strconv.FormatUint(n, 10) }

// cell защищает от формул: имена программ и сайтов приходят извне, а таблица
// выполнила бы ячейку, которая начинается с «=».
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func exportRoutes(mux *http.ServeMux, st *store.Store) {
	csvRoute := func(pattern, name string, f func(*store.Store, *http.Request) ([][]string, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if st == nil {
				writeError(w, http.StatusServiceUnavailable, errNoHistory)
				return
			}
			rows, err := f(st, r)
			if errors.Is(err, errBadRange) || errors.Is(err, errBadFilter) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			} else if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			fileHeaders(w, "text/csv; charset=utf-8", name, "csv")
			w.Write([]byte("\ufeff")) // иначе Excel покажет русские буквы неверно
			csv.NewWriter(w).WriteAll(rows)
		})
	}
	csvRoute("GET /api/export/history.csv", "history", historyCSV)
	csvRoute("GET /api/export/journal.csv", "journal", journalCSV)

	// /api/export/packets?proto=tcp4&laddr=..&lport=..&raddr=..&rport=..
	// Без proto: все пакеты, которые сейчас в памяти.
	mux.HandleFunc("GET /api/export/packets", func(w http.ResponseWriter, r *http.Request) {
		var q *collector.PacketQuery
		if r.URL.Query().Has("proto") {
			v := packetQuery(r)
			q = &v
		}
		var buf bytes.Buffer // сначала в память: ошибку после начала файла уже не показать
		switch err := collector.ExportPackets(&buf, q); {
		case errors.Is(err, collector.ErrNoCapture), errors.Is(err, collector.ErrNoPackets):
			writeError(w, http.StatusConflict, err.Error())
			return
		case err != nil:
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		ext := "pcap"
		if bytes.HasPrefix(buf.Bytes(), []byte{0x0a, 0x0d, 0x0d, 0x0a}) {
			ext = "pcapng"
		}
		fileHeaders(w, "application/vnd.tcpdump.pcap", "packets", ext)
		buf.WriteTo(w)
	})
}

func fileHeaders(w http.ResponseWriter, contentType, name, ext string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="packetpulse-`+name+"-"+time.Now().Format("2006-01-02-1504")+"."+ext+`"`)
	w.Header().Set("Cache-Control", "no-store")
}
