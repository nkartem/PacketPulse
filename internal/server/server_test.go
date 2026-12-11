package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
)

const testToken = "secret-token"

var static = fstest.MapFS{"index.html": {Data: []byte("page")}}

func newAgent(t *testing.T, token string) http.Handler {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := collector.New(time.Minute)
	go c.Run(ctx)
	return NewAgent(c, static, token)
}

func get(h http.Handler, target, host string, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.Host = host
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestForeignHostIsRejected(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	for name, h := range map[string]http.Handler{"agent": newAgent(t, ""), "ui": NewUI(u, static, "")} {
		for _, host := range []string{"evil.example", "evil.example:9100", "localhost.evil.example", ""} {
			if w := get(h, "/", host, nil); w.Code != http.StatusForbidden {
				t.Errorf("%s, Host %q: код %d, нужен 403", name, host, w.Code)
			}
		}
		for _, host := range []string{"localhost:8080", "LOCALHOST", "127.0.0.1:9100", "[::1]:9100", "host.docker.internal:9100"} {
			if w := get(h, "/", host, nil); w.Code != http.StatusOK {
				t.Errorf("%s, Host %q: код %d, нужен 200", name, host, w.Code)
			}
		}
	}
}

func TestAgentAPINeedsToken(t *testing.T) {
	h := newAgent(t, testToken)
	const path, host = "/api/lan/packets", "127.0.0.1:9100"
	cases := []struct {
		name   string
		header map[string]string
		want   int
	}{
		{"без токена", nil, http.StatusUnauthorized},
		{"чужой токен", map[string]string{"Authorization": "Bearer wrong"}, http.StatusUnauthorized},
		{"верный токен", map[string]string{"Authorization": "Bearer " + testToken}, http.StatusOK},
		{"верный cookie", map[string]string{"Cookie": "pp_token=" + testToken}, http.StatusOK},
	}
	for _, c := range cases {
		if w := get(h, path, host, c.header); w.Code != c.want {
			t.Errorf("%s: код %d, нужен %d", c.name, w.Code, c.want)
		}
	}
	if w := get(h, "/healthz", host, nil); w.Code != http.StatusOK {
		t.Errorf("healthz должен работать без токена, код %d", w.Code)
	}
}

// Ссылка с токеном из терминала открывает страницу агента без Docker.
func TestAgentLoginLinkSetsCookie(t *testing.T) {
	h := newAgent(t, testToken)
	w := get(h, "/?token="+testToken, "127.0.0.1:9100", nil)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" || len(cookies) != 1 {
		t.Fatalf("код %d, Location %q, cookies %v", w.Code, w.Header().Get("Location"), cookies)
	}
	if c := cookies[0]; !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie должен быть HttpOnly и SameSite=Strict: %v", c)
	}
	if w := get(h, "/?token=wrong", "127.0.0.1:9100", nil); len(w.Result().Cookies()) != 0 {
		t.Error("неверный токен не должен давать cookie")
	}
}

// Весь путь: браузер → UI → агент.
func TestUIPassesTokenToAgent(t *testing.T) {
	agent := httptest.NewServer(newAgent(t, testToken))
	defer agent.Close()
	u, _ := url.Parse(agent.URL)

	if w := get(NewUI(u, static, testToken), "/api/lan/packets", "localhost:8080", nil); w.Code != http.StatusOK {
		t.Errorf("с токеном: код %d, нужен 200", w.Code)
	}
	w := get(NewUI(u, static, ""), "/api/lan/packets", "localhost:8080", nil)
	body, _ := io.ReadAll(w.Body)
	if w.Code != http.StatusUnauthorized || !strings.Contains(string(body), `"error"`) {
		t.Errorf("без токена: код %d, тело %s", w.Code, body)
	}
}
