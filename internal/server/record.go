package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/nkartem/PacketPulse/internal/wire"
)

// recordRoutes: долгая запись трафика на диск (internal/wire/record.go).
func recordRoutes(mux *http.ServeMux, s *wire.Session) {
	mux.HandleFunc("GET /api/record", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, wire.Rec.Status())
	})
	// /api/record/file?name= — скачать файл записи.
	mux.HandleFunc("GET /api/record/file", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		f, size, err := wire.Rec.Open(name)
		if err != nil {
			recordError(w, err)
			return
		}
		defer f.Close()
		h := w.Header()
		h.Set("Content-Type", "application/vnd.tcpdump.pcap")
		h.Set("Content-Disposition", `attachment; filename="`+name+`"`) // имя уже проверено
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Length", strconv.FormatInt(size, 10))
		io.CopyN(w, f, size) // файл может ещё расти, отдаём то, что есть
	})
	// Только POST с JSON: такой запрос чужой сайт без разрешения не отправит.
	post := func(pattern string, f func(w http.ResponseWriter, body []byte)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			body, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
			if ct != "application/json" || err != nil {
				writeError(w, http.StatusBadRequest, errNeedJSON.Error())
				return
			}
			f(w, body)
		})
	}
	reply := func(w http.ResponseWriter, err error) {
		if err != nil {
			recordError(w, err)
			return
		}
		writeJSON(w, wire.Rec.Status())
	}
	post("POST /api/record/start", func(w http.ResponseWriter, body []byte) {
		var o wire.RecordOptions
		if json.Unmarshal(body, &o) != nil {
			writeError(w, http.StatusBadRequest, errNeedJSON.Error())
			return
		}
		reply(w, wire.Rec.Start(o))
	})
	post("POST /api/record/stop", func(w http.ResponseWriter, _ []byte) {
		wire.Rec.Stop()
		reply(w, nil)
	})
	named := func(f func(w http.ResponseWriter, name string)) func(http.ResponseWriter, []byte) {
		return func(w http.ResponseWriter, body []byte) {
			var v struct{ Name string }
			if json.Unmarshal(body, &v) != nil {
				writeError(w, http.StatusBadRequest, errNeedJSON.Error())
				return
			}
			f(w, v.Name)
		}
	}
	post("POST /api/record/delete", named(func(w http.ResponseWriter, name string) { reply(w, wire.Rec.Delete(name)) }))
	// Открыть файл на вкладке «Пакеты».
	post("POST /api/record/open", named(func(w http.ResponseWriter, name string) {
		f, size, err := wire.Rec.Open(name)
		if err != nil {
			recordError(w, err)
			return
		}
		defer f.Close()
		loadCapture(w, s, name, io.LimitReader(f, size))
	}))
}

func recordError(w http.ResponseWriter, err error) {
	code := http.StatusConflict
	if errors.Is(err, wire.ErrRecNoFile) {
		code = http.StatusNotFound
	}
	writeError(w, code, err.Error())
}
