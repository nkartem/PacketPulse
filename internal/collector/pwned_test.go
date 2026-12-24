package collector

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestPwnedRange(t *testing.T) {
	a, b := strings.Repeat("A", 35), strings.Repeat("B", 35)
	status, body, calls := 200, "", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/range/5BAA6" || r.Header.Get("Add-Padding") != "true" || r.Header.Get("User-Agent") != "PacketPulse" || r.URL.RawQuery != "" {
			t.Errorf("%s %v", r.URL, r.Header)
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	defer func(u string) { pwnedURL = u }(pwnedURL)
	pwnedURL = srv.URL + "/range/"

	body = a + ":42\r\n" + b + ":0\r\nмусор\r\nXYZ:7"
	if m, err := PwnedRange(t.Context(), "5BAA6"); err != nil || len(m) != 1 || m[a] != 42 {
		t.Errorf("%v %v", m, err)
	}
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{{200, "", errPwned}, {200, "<html>вход в сеть отеля</html>", errPwned}, {200, a + ":1\n" + strings.Repeat("x\n", maxPwnedBody/2), errPwned},
		{200, a + ":1\n" + strings.Repeat("x", 1<<17), errPwned}, {429, "", errPwnedBusy}, {500, a + ":1", errPwned}, {302, a + ":1", errPwned}} {
		status, body = c.status, c.body
		if m, err := PwnedRange(t.Context(), "5BAA6"); err != c.want || m != nil {
			t.Errorf("%d: %v", c.status, err)
		}
	}
	calls = 0
	for _, p := range []string{"", "5BAA", "5BAA61", "5baa6", "../..", "5BAA6\n"} {
		if _, err := PwnedRange(t.Context(), p); err != ErrPwnedPrefix {
			t.Errorf("%q: %v", p, err)
		}
	}
	if calls != 0 {
		t.Error("неверный префикс ушёл в интернет")
	}
	srv.Close()
	if _, err := PwnedRange(t.Context(), "5BAA6"); err == nil || strings.Contains(err.Error(), "5BAA6") {
		t.Errorf("%v", err)
	}
}

func TestPwnedTextsAreTranslated(t *testing.T) {
	dict, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []error{ErrPwnedPrefix, errPwned, errPwnedBusy} {
		if !strings.Contains(string(dict), "\n  "+strconv.Quote(e.Error())+": ") {
			t.Errorf("нет перевода: %s", e)
		}
	}
}
