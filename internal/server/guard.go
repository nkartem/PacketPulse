package server

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const tokenCookie = "pp_token"

// Страница берёт всё только у агента. Если в неё когда-нибудь попадёт чужой
// код из имени устройства или сайта, браузер его не выполнит. Стили в атрибутах
// ставит сама страница, blob: и data: это сохранение отчётов и картинки.
const pagePolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; " +
	"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// guardSite отклоняет запросы к API, которые браузер отправил с чужого сайта.
// Прочитать ответ чужой сайт и так не может, но мог бы, например, запустить
// поиск устройств. Программы без браузера заголовок не присылают.
func guardSite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", pagePolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if s := r.Header.Get("Sec-Fetch-Site"); strings.HasPrefix(r.URL.Path, "/api/") && s != "" && s != "same-origin" && s != "none" {
			writeError(w, http.StatusForbidden, "запрос с чужого сайта отклонён")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// guardHost пропускает только запросы к этому компьютеру. Без проверки
// вредоносный сайт мог бы направить своё имя на 127.0.0.1 (DNS rebinding)
// и читать ответы: для браузера это был бы тот же сайт. IP-адреса
// разрешены: такая подмена работает только с именами.
func guardHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowedHost(r.Host) {
			writeError(w, http.StatusForbidden, "запрос с чужим именем хоста отклонён")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func allowedHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" || host == "host.docker.internal" {
		return true
	}
	_, err := netip.ParseAddr(host)
	return err == nil
}

// guardToken требует токен для /api/. Его присылает интерфейс из Docker
// (заголовок Authorization) или браузер (cookie), если страницу агента
// открыли по ссылке /?token=… Пустой token отключает проверку.
func guardToken(next http.Handler, token string) http.Handler {
	if token == "" {
		return next
	}
	same := func(s string) bool { return subtle.ConstantTimeCompare([]byte(s), []byte(token)) == 1 }
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && same(r.URL.Query().Get("token")) {
			http.SetCookie(w, &http.Cookie{Name: tokenCookie, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther) // убираем токен из адресной строки
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			ok := same(bearer)
			if c, err := r.Cookie(tokenCookie); err == nil && same(c.Value) {
				ok = true
			}
			if !ok {
				writeError(w, http.StatusUnauthorized, "токен не подошёл: откройте ссылку из make link или перезапустите make up и агента")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
