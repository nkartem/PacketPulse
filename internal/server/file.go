package server

import (
	"crypto/rand"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nkartem/PacketPulse/internal/carve"
	"github.com/nkartem/PacketPulse/internal/wire"
)

const keepFile = 15 * time.Minute // столько держим разобранный файл в памяти

// fileShelf держит в памяти последний разобранный файл, чтобы из него можно
// было скачать найденные части. На диск файл не пишется.
type fileShelf struct {
	busy   chan struct{} // разбираем по одному: файл бывает до 100 МБ
	mu     sync.Mutex
	id     string
	body   []byte
	report *carve.Report
	timer  *time.Timer
}

func (f *fileShelf) put(body []byte, r *carve.Report) string {
	id := rand.Text()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.timer != nil {
		f.timer.Stop()
	}
	f.id, f.body, f.report = id, body, r
	f.timer = time.AfterFunc(keepFile, func() { f.drop(id) })
	return id
}

func (f *fileShelf) drop(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.id == id {
		f.id, f.body, f.report = "", nil, nil
	}
}

func (f *fileShelf) get(id string) ([]byte, *carve.Report) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id == "" || f.id != id {
		return nil, nil
	}
	return f.body, f.report
}

// fileRoutes: разбор одного файла, с диска или из трафика.
func fileRoutes(mux *http.ServeMux, s *wire.Session) {
	shelf := &fileShelf{busy: make(chan struct{}, 1)}
	// POST /api/file/analyze?name=, тело — сам файл, или ?object=ID с пустым
	// телом: файл из трафика. application/octet-stream требует разрешения CORS.
	mux.HandleFunc("POST /api/file/analyze", func(w http.ResponseWriter, r *http.Request) {
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/octet-stream" {
			writeError(w, http.StatusBadRequest, "нужен запрос с Content-Type: application/octet-stream")
			return
		}
		select {
		case shelf.busy <- struct{}{}:
			defer func() { <-shelf.busy }()
		default:
			writeError(w, http.StatusConflict, "другой файл ещё разбирается, подождите")
			return
		}
		q := r.URL.Query()
		name, declared := path.Base(strings.ReplaceAll(q.Get("name"), "\\", "/")), ""
		if name == "." || name == "/" || len(name) > 400 {
			name = "file"
		}
		var body []byte
		if id := q.Get("object"); id != "" {
			o, b, err := s.Object(r.Context(), id)
			if err != nil {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			name, declared, body = o.Name, o.Type, b
		} else {
			// Клиент, который перестал присылать файл, не должен занимать очередь.
			http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Minute))
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, carve.MaxFile))
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				writeError(w, http.StatusRequestEntityTooLarge, "файл больше 100 МБ")
				return
			} else if err != nil {
				writeError(w, http.StatusBadRequest, "файл не дошёл до конца")
				return
			}
			body = b
		}
		if len(body) == 0 {
			writeError(w, http.StatusBadRequest, "файл пустой")
			return
		}
		rep, err := carve.Analyze(r.Context(), name, declared, body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, struct {
			ID string `json:"id"`
			*carve.Report
		}{shelf.put(body, rep), rep})
	})
	// GET /api/file/part?id=&off= — найденная часть, только на скачивание.
	mux.HandleFunc("GET /api/file/part", func(w http.ResponseWriter, r *http.Request) {
		body, rep := shelf.get(r.URL.Query().Get("id"))
		if rep == nil {
			writeError(w, http.StatusNotFound, "этого файла уже нет в памяти, разберите его снова")
			return
		}
		off, err := strconv.Atoi(r.URL.Query().Get("off"))
		from, to, ext, ok := rep.Part(off)
		if err != nil || !ok {
			writeError(w, http.StatusNotFound, "такой части в файле нет")
			return
		}
		fileHeaders(w, "application/octet-stream", "part-"+strconv.Itoa(off), strings.TrimPrefix(ext, "."))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(body[from:to])
	})
}
