package server

import (
	"archive/zip"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/nkartem/PacketPulse/internal/wire"
)

// objectRoutes: файлы, найденные в трафике. Их прислал кто угодно, поэтому
// браузер получает их только на скачивание и никогда не показывает.
func objectRoutes(mux *http.ServeMux, s *wire.Session) {
	// /api/wire/objects?filter= — список файлов.
	mux.HandleFunc("GET /api/wire/objects", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.ObjectList(r.Context(), r.URL.Query().Get("filter"))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, res)
	})
	// /api/wire/attacks?filter= — признаки атак в запросах HTTP.
	mux.HandleFunc("GET /api/wire/attacks", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.Attacks(r.Context(), r.URL.Query().Get("filter"))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, res)
	})
	// /api/wire/review?filter= — выводы, статистика и связи для графа.
	mux.HandleFunc("GET /api/wire/review", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.Review(r.Context(), r.URL.Query().Get("filter"), ownAddr())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, res)
	})
	// /api/wire/object?id= — один файл.
	mux.HandleFunc("GET /api/wire/object", func(w http.ResponseWriter, r *http.Request) {
		_, body, err := s.Object(r.Context(), r.URL.Query().Get("id"))
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		fileHeaders(w, "application/octet-stream", "file", "bin") // имя подставит страница
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(body)
	})
	// /api/wire/objects.zip?filter= — все файлы сразу.
	mux.HandleFunc("GET /api/wire/objects.zip", func(w http.ResponseWriter, r *http.Request) {
		var zw *zip.Writer
		n, used := 0, map[string]bool{}
		rc := http.NewResponseController(w)
		err := s.EachObject(r.Context(), r.URL.Query().Get("filter"), func(o wire.Object, body []byte) error {
			if zw == nil {
				fileHeaders(w, "application/zip", "files", "zip")
				zw = zip.NewWriter(w)
			}
			if n++; n > wire.MaxObjects {
				return errTooMany
			}
			name := fmt.Sprintf("%d-%s", o.No, o.Name)
			for i := 2; used[name]; i++ {
				name = fmt.Sprintf("%d-%d-%s", o.No, i, o.Name)
			}
			used[name] = true
			// Файлы собираются по мере отправки, и остальные запросы ждут. Клиент,
			// который перестал читать, не должен держать их вечно.
			rc.SetWriteDeadline(time.Now().Add(stalledClient))
			f, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()})
			if err == nil {
				_, err = f.Write(body)
			}
			return err
		})
		switch {
		case zw != nil && (err == nil || errors.Is(err, errTooMany)):
			rc.SetWriteDeadline(time.Now().Add(stalledClient))
			zw.Close()
		case zw != nil:
			panic(http.ErrAbortHandler) // оборвать, чтобы неполный архив не сошёл за целый
		case err != nil:
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusConflict, "файлов не нашли")
		}
	})
}

const stalledClient = 30 * time.Second // столько даём на отправку одного файла архива

var errTooMany = errors.New("слишком много файлов")

// ownAddr узнаёт адреса этого Mac: его собственные проверки сети не тревога.
func ownAddr() func(netip.Addr) bool {
	own := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			own[p.Addr().Unmap().WithZone("")] = true
		}
	}
	return func(a netip.Addr) bool { return own[a.Unmap().WithZone("")] }
}
