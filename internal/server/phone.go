package server

import (
	"errors"
	"net/http"

	"github.com/nkartem/PacketPulse/internal/phone"
)

// Уведомления на телефон. Токены идут только в одну сторону: сохранить их
// страница может, а прочитать нет.
func phoneRoutes(mux *http.ServeMux, ph *phone.Service) {
	handle := func(pattern string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if ph == nil {
				writeError(w, http.StatusServiceUnavailable, errNoHistory)
				return
			}
			v, err := f(r)
			var bad phone.ConfError
			switch {
			case errors.As(err, &bad), errors.Is(err, errNeedJSON):
				writeError(w, http.StatusBadRequest, err.Error())
			case err != nil:
				writeError(w, http.StatusBadGateway, err.Error())
			default:
				writeJSON(w, v)
			}
		})
	}
	// GET /api/phone — каналы и их состояние, без токенов.
	handle("GET /api/phone", func(*http.Request) (any, error) { return ph.Info(), nil })
	// POST /api/phone {when, brief, lang, telegram, slack, whatsapp, forget} — любая часть.
	handle("POST /api/phone", func(r *http.Request) (any, error) {
		var p phone.Patch
		if !jsonBody(r, &p) {
			return nil, errNeedJSON
		}
		if err := ph.Save(p); err != nil {
			return nil, err
		}
		return ph.Info(), nil
	})
	// POST /api/phone/test {channel} — прислать проверочное сообщение сейчас.
	handle("POST /api/phone/test", func(r *http.Request) (any, error) {
		var v struct{ Channel string }
		if !jsonBody(r, &v) {
			return nil, errNeedJSON
		}
		if err := ph.Test(r.Context(), v.Channel); err != nil {
			return nil, err
		}
		return ph.Info(), nil
	})
	// POST /api/phone/chats {token} — кто писал боту Telegram.
	handle("POST /api/phone/chats", func(r *http.Request) (any, error) {
		var v struct{ Token string }
		if !jsonBody(r, &v) {
			return nil, errNeedJSON
		}
		chats, err := ph.Chats(r.Context(), v.Token)
		return map[string]any{"chats": chats}, err
	})
}
