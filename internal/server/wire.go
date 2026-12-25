package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/wire"
)

const maxCaptureUpload = 200 << 20 // файл .pcap, который открывают на вкладке «Пакеты»

// wireRoutes: вкладка «Пакеты» — анализатор в духе Wireshark.
func wireRoutes(mux *http.ServeMux, s *wire.Session) {
	mux.HandleFunc("GET /api/wire/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.Status())
	})
	mux.HandleFunc("GET /api/wire/ifaces", func(w http.ResponseWriter, r *http.Request) {
		ifaces, err := wire.Interfaces()
		res := map[string]any{"liveSupported": wire.LiveSupported, "ifaces": ifaces}
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, res)
	})
	mux.HandleFunc("GET /api/wire/fields", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, wire.Fields())
	})
	// /api/wire/bpf?expr= — проверить фильтр захвата, пока его набирают.
	mux.HandleFunc("GET /api/wire/bpf", func(w http.ResponseWriter, r *http.Request) {
		res := map[string]any{"ok": true}
		if err := wire.CheckBPF(r.URL.Query().Get("expr")); err != nil {
			res["ok"], res["error"] = false, err.Error()
		}
		writeJSON(w, res)
	})
	// /api/wire/filter?expr= — проверить фильтр отображения.
	mux.HandleFunc("GET /api/wire/filter", func(w http.ResponseWriter, r *http.Request) {
		_, err := wire.ParseFilter(r.URL.Query().Get("expr"))
		var fe *wire.FilterError
		if errors.As(err, &fe) {
			writeJSON(w, map[string]any{"ok": false, "error": fe.Msg, "pos": fe.Pos})
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	// /api/wire/list?filter=&from=&count= — строки списка; from=-1 — последние.
	mux.HandleFunc("GET /api/wire/list", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		from, err := strconv.Atoi(q.Get("from"))
		if err != nil {
			from = 0
		}
		count, err := strconv.Atoi(q.Get("count"))
		if err != nil {
			count = 200
		}
		writeJSON(w, s.List(q.Get("filter"), from, count))
	})
	mux.HandleFunc("GET /api/wire/packet", func(w http.ResponseWriter, r *http.Request) {
		no, _ := strconv.Atoi(r.URL.Query().Get("no"))
		d, err := s.Detail(no)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, d)
	})
	mux.HandleFunc("GET /api/wire/follow", func(w http.ResponseWriter, r *http.Request) {
		no, _ := strconv.Atoi(r.URL.Query().Get("no"))
		st, err := s.Follow(no)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, st)
	})
	mux.HandleFunc("GET /api/wire/stats", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		iv, _ := strconv.ParseFloat(q.Get("interval"), 64)
		writeJSON(w, s.Stats(q.Get("filter"), q.Get("kind"), iv))
	})
	// /api/wire/save?filter=&format=pcap — пакеты, которые сейчас видны, в .pcapng или .pcap.
	mux.HandleFunc("GET /api/wire/save", func(w http.ResponseWriter, r *http.Request) {
		frames, err := s.Export(r.URL.Query().Get("filter"))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(frames) == 0 {
			writeError(w, http.StatusConflict, "нет пакетов для сохранения")
			return
		}
		var buf bytes.Buffer
		write, ext := wire.WritePcapng, "pcapng"
		if r.URL.Query().Get("format") == "pcap" {
			write, ext = wire.WritePcap, "pcap"
		}
		if err := write(&buf, frames); errors.Is(err, wire.ErrMixedLinks) {
			writeError(w, http.StatusConflict, err.Error())
			return
		} else if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		fileHeaders(w, "application/vnd.tcpdump.pcap", "capture", ext)
		buf.WriteTo(w)
	})

	objectRoutes(mux, s)
	fileRoutes(mux, s)
	recordRoutes(mux, s)

	// Действия меняют состояние агента, поэтому только POST с JSON: такой
	// запрос чужой сайт не отправит без разрешения (CORS).
	post := func(pattern string, f func(body []byte) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
				writeError(w, http.StatusBadRequest, errNeedJSON.Error())
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			v, err := f(body)
			if err != nil {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			writeJSON(w, v)
		})
	}
	post("POST /api/wire/start", func(body []byte) (any, error) {
		var o wire.LiveOptions
		if err := json.Unmarshal(body, &o); err != nil {
			return nil, errors.New("нужен JSON {ifaces, filter, promisc, pktap}")
		}
		if err := s.StartLive(o); err != nil {
			return nil, err
		}
		return s.Status(), nil
	})
	post("POST /api/wire/stop", func([]byte) (any, error) {
		s.StopLive()
		return s.Status(), nil
	})
	post("POST /api/wire/clear", func([]byte) (any, error) {
		s.Reset("", "", "")
		return s.Status(), nil
	})
	// Взять пакеты, которые агент и так держит в памяти для других вкладок.
	post("POST /api/wire/memory", func([]byte) (any, error) {
		frames, err := collector.RawFrames()
		if err != nil {
			return nil, err
		}
		s.Reset("memory", "память агента", "")
		for _, f := range frames {
			if s.Add(f) != nil {
				break
			}
		}
		return s.Status(), nil
	})

	// POST /api/wire/open?name=file.pcapng, тело — сам файл.
	// application/octet-stream тоже требует разрешения CORS.
	mux.HandleFunc("POST /api/wire/open", func(w http.ResponseWriter, r *http.Request) {
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/octet-stream" {
			writeError(w, http.StatusBadRequest, "нужен запрос с Content-Type: application/octet-stream")
			return
		}
		name := path.Base(strings.ReplaceAll(r.URL.Query().Get("name"), "\\", "/"))
		if name == "." || name == "/" || len(name) > 200 {
			name = "файл"
		}
		loadCapture(w, s, name, http.MaxBytesReader(w, r.Body, maxCaptureUpload))
	})
}

// loadCapture читает файл захвата в сессию и отвечает её состоянием.
func loadCapture(w http.ResponseWriter, s *wire.Session, name string, body io.Reader) {
	s.Reset("file", name, "")
	err := wire.ReadCapture(body, s.Add)
	st := s.Status()
	var tooBig *http.MaxBytesError
	switch {
	case errors.Is(err, wire.ErrFull):
		s.SetError("файл больше, чем помещается в память: показаны первые пакеты")
	case errors.As(err, &tooBig):
		s.SetError("файл больше 200 МБ: показаны первые пакеты")
	case err != nil && st.Frames == 0:
		s.Reset("", "", "")
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		s.SetError(err.Error() + "; показаны пакеты до ошибки")
	}
	writeJSON(w, s.Status())
}
