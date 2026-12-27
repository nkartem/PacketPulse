package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
)

const testToken = "secret-token"

var static = fstest.MapFS{"index.html": {Data: []byte("page")}}

func newAgent(t *testing.T, token string) http.Handler {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := collector.New(time.Minute)
	go c.Run(ctx)
	return NewAgent(c, nil, nil, static, token)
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

func TestHistoryAPI(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	st.AddTraffic([]store.Traffic{{Minute: now.Truncate(time.Minute), App: "Chrome", Rx: 7, Tx: 3}})
	st.SaveConns([]*store.Conn{{First: now, Last: now, App: "Chrome", RemoteAddr: "127.0.0.1", Site: "example.com"}})
	st.AddEvent(store.Event{Time: now, Kind: "device", Title: "t"})
	h := NewAgent(collector.New(time.Minute), st, nil, static, "")
	call := func(method, path string, v any) int {
		r := httptest.NewRequest(method, path, nil)
		r.Host = "localhost"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		json.Unmarshal(w.Body.Bytes(), v)
		return w.Code
	}

	var hist struct{ Apps []store.AppTotal }
	if code := call("GET", "/api/history?range=day", &hist); code != 200 || len(hist.Apps) != 1 || hist.Apps[0].Rx != 7 {
		t.Errorf("история: %d %+v", code, hist)
	}
	if code := call("GET", "/api/history?range=year", &hist); code != http.StatusBadRequest {
		t.Errorf("неизвестный отрезок: %d", code)
	}
	var j struct{ Connections []store.Conn }
	if call("GET", "/api/journal?q=example", &j); len(j.Connections) != 1 {
		t.Errorf("журнал: %+v", j)
	}
	if call("GET", "/api/journal?q=nothing", &j); len(j.Connections) != 0 {
		t.Errorf("поиск в журнале: %+v", j)
	}
	if call("GET", "/api/journal?q=example&proto=udp", &j); len(j.Connections) != 0 {
		t.Errorf("фильтр журнала: %+v", j)
	}
	for _, bad := range []string{"proto=x", "scope=x", "range=x", "min=x", "min=-1"} {
		for _, p := range []string{"/api/journal?", "/api/export/journal.csv?"} {
			if code := call("GET", p+bad, &j); code != http.StatusBadRequest {
				t.Errorf("%s%s: %d", p, bad, code)
			}
		}
	}
	var ev struct{ Unread int }
	if call("GET", "/api/events", &ev); ev.Unread != 1 {
		t.Errorf("события: %+v", ev)
	}
	call("POST", "/api/events/read", &ev)
	if call("GET", "/api/events", &ev); ev.Unread != 0 {
		t.Errorf("после прочтения: %+v", ev)
	}
}

func TestHistoryAPIWithoutDatabase(t *testing.T) {
	h := newAgent(t, "")
	for _, p := range []string{"/api/history?range=hour", "/api/journal", "/api/events"} {
		if w := get(h, p, "localhost", nil); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"error"`) {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
	}
}

func TestCSVExport(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	st.AddTraffic([]store.Traffic{{Minute: now.Truncate(time.Minute), App: `Say "hi", app`, Rx: 7, Tx: 3}})
	st.SaveConns([]*store.Conn{{First: now, Last: now, App: "Chrome", Site: "=HYPERLINK(1)", RemoteAddr: "1.2.3.4"}})
	h := NewAgent(collector.New(time.Minute), st, nil, static, "")
	read := func(path string) [][]string {
		t.Helper()
		w := get(h, path, "localhost", nil)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), ".csv") {
			t.Fatalf("%s: %d %v", path, w.Code, w.Header())
		}
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
		if err != nil || len(rows) != 2 {
			t.Fatalf("%s: %v %v", path, rows, err)
		}
		return rows
	}
	if r := read("/api/export/history.csv?range=hour"); r[1][1] != `Say "hi", app` || r[1][2] != "7" {
		t.Errorf("%v", r)
	}
	// Имя сайта приходит из сети: таблица не должна выполнить его как формулу.
	if r := read("/api/export/journal.csv?q=chrome"); !slices.Contains(r[1], "'=HYPERLINK(1)") {
		t.Errorf("%v", r)
	}
}

func TestRenameDevice(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := NewAgent(collector.New(time.Minute), st, nil, static, "")
	post := func(contentType, body string) int {
		r := httptest.NewRequest("POST", "/api/lan/name", strings.NewReader(body))
		r.Host = "localhost"
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if code := post("application/json", `{"mac":"AA:bb:cc:dd:ee:0f","name":"  Телевизор "}`); code != 200 {
		t.Fatalf("код %d", code)
	}
	if n, _ := st.DeviceNames(); n["aa:bb:cc:dd:ee:0f"] != "Телевизор" {
		t.Errorf("%v", n)
	}
	for _, bad := range []string{`{"mac":"nope","name":"x"}`, `{`, `{"mac":"aa:bb:cc:dd:ee:0f","name":"` + strings.Repeat("я", 65) + `"}`} {
		if code := post("application/json", bad); code != http.StatusBadRequest {
			t.Errorf("%.40s: код %d", bad, code)
		}
	}
	// Обычная форма с чужого сайта может отправить только text/plain.
	if code := post("text/plain", `{"mac":"aa:bb:cc:dd:ee:0f","name":"взлом"}`); code != http.StatusBadRequest {
		t.Errorf("text/plain: код %d", code)
	}
}

func TestSetDeviceModel(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := NewAgent(collector.New(time.Minute), st, nil, static, "")
	for _, c := range []struct {
		ct, model string
		code      int
	}{
		{"application/json", " QE55Q60B ", 200}, {"application/json", "телевизор", 400}, {"text/plain", "QE55Q60B", 400},
	} {
		r := httptest.NewRequest("POST", "/api/lan/model", strings.NewReader(`{"mac":"aa:bb:cc:dd:ee:0f","model":"`+c.model+`"}`))
		r.Host = "localhost"
		r.Header.Set("Content-Type", c.ct)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("%s %s: код %d, нужен %d", c.ct, c.model, w.Code, c.code)
		}
	}
	if m, _ := st.DeviceModels(); m["aa:bb:cc:dd:ee:0f"] != "QE55Q60B" {
		t.Errorf("%v", m)
	}
}

// Проверять можно только соседей по своей сети, и только со своей страницы.
func TestDeviceCheckIsGuarded(t *testing.T) {
	h := newAgent(t, testToken)
	post := func(ct, token, path, body string) int {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Host = "localhost"
		r.Header.Set("Content-Type", ct)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	const good = `{"ip":"8.8.8.8","what":"ports"}`
	if c := post("application/json", "wrong", "/api/lan/check", good); c != http.StatusUnauthorized {
		t.Errorf("без токена: код %d", c)
	}
	for name, c := range map[string]int{
		"адрес из интернета":  post("application/json", testToken, "/api/lan/check", good),
		"чужая форма":         post("text/plain", testToken, "/api/lan/check", good),
		"автопроверка без on": post("application/json", testToken, "/api/lan/autocheck", `{}`),
	} {
		if c != http.StatusBadRequest {
			t.Errorf("%s: код %d, нужен 400", name, c)
		}
	}
}

func TestFixesAPI(t *testing.T) {
	w := get(newAgent(t, ""), "/api/lan/fixes", "localhost", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestDatabaseAPI(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := time.Now().Add(-30 * 24 * time.Hour)
	st.AddEvent(store.Event{Time: old, Kind: "device", Title: "t"})
	st.AddEvent(store.Event{Time: time.Now(), Kind: "device", Title: "t"})
	h := NewAgent(collector.New(time.Minute), st, nil, static, "")
	call := func(method, path, ctype, body string, v any) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "localhost"
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if v != nil {
			json.Unmarshal(w.Body.Bytes(), v)
		}
		return w.Code
	}

	var info store.DBInfo
	if code := call("GET", "/api/db", "", "", &info); code != 200 || info.Path == "" || len(info.Tables) == 0 {
		t.Errorf("сведения о базе: %d %+v", code, info)
	}
	var plan store.CleanPlan
	if code := call("GET", "/api/db/clean?tables=events&days=7", "", "", &plan); code != 200 || plan.Rows != 1 {
		t.Errorf("план очистки: %d %+v", code, plan)
	}
	for name, c := range map[string]struct{ path, ctype, body string }{
		"неизвестная таблица":   {"/api/db/clean?tables=names&days=7", "", ""},
		"отрицательный срок":    {"/api/db/clean?tables=events&days=-1", "", ""},
		"без подтверждения":     {"/api/db/clean", "application/json", `{"tables":["events"],"days":7}`},
		"не JSON":               {"/api/db/clean", "text/plain", `{"tables":["events"],"days":7,"confirm":true}`},
		"сжатие без JSON":       {"/api/db/vacuum", "application/x-www-form-urlencoded", ""},
		"чистить чужую таблицу": {"/api/db/clean", "application/json", `{"tables":["names"],"days":0,"confirm":true}`},
	} {
		method := "POST"
		if c.ctype == "" {
			method = "GET"
		}
		if code := call(method, c.path, c.ctype, c.body, nil); code != http.StatusBadRequest {
			t.Errorf("%s: код %d, нужен 400", name, code)
		}
	}
	var res store.CleanResult
	if code := call("POST", "/api/db/clean", "application/json", `{"tables":["events"],"days":7,"vacuum":true,"confirm":true}`, &res); code != 200 || res.Rows != 1 || !res.Vacuumed {
		t.Errorf("очистка: %d %+v", code, res)
	}
	var ev struct{ Events []store.Event }
	if call("GET", "/api/events", "", "", &ev); len(ev.Events) != 1 {
		t.Errorf("свежее уведомление должно остаться: %+v", ev)
	}
	if code := call("POST", "/api/db/vacuum", "application/json", "{}", nil); code != 200 {
		t.Errorf("сжатие: %d", code)
	}
}

func TestDatabaseAPIWithoutDatabase(t *testing.T) {
	h := newAgent(t, "")
	if w := get(h, "/api/db", "localhost", nil); w.Code != http.StatusServiceUnavailable {
		t.Errorf("/api/db без базы: %d", w.Code)
	}
}

// Файлы из трафика браузер только сохраняет: показывать их опасно.
func TestObjectsAPI(t *testing.T) {
	h := newAgent(t, "")
	if w := get(h, "/api/wire/objects", "localhost", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"objects":[]`) {
		t.Errorf("пустой список: %d %s", w.Code, w.Body)
	}
	for path, code := range map[string]int{
		"/api/wire/objects?filter=tcp+%3D%3D%3D": http.StatusBadRequest,
		"/api/wire/object?id=1-2-3-0":            http.StatusNotFound,
		"/api/wire/objects.zip":                  http.StatusConflict,
	} {
		if w := get(h, path, "localhost", nil); w.Code != code {
			t.Errorf("%s: %d, нужно %d", path, w.Code, code)
		}
	}
}

func TestReviewAPI(t *testing.T) {
	h := newAgent(t, "")
	if w := get(h, "/api/wire/review", "localhost", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"flows":[]`) {
		t.Errorf("пустой обзор: %d %s", w.Code, w.Body)
	}
	if w := get(h, "/api/wire/review?filter=tcp+%3D%3D%3D", "localhost", nil); w.Code != http.StatusBadRequest {
		t.Errorf("ошибка в фильтре: %d", w.Code)
	}
}

func TestFileAPI(t *testing.T) {
	h := newAgent(t, "")
	post := func(query, ct string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/file/analyze?"+query, bytes.NewReader(body))
		r.Host = "localhost"
		r.Header.Set("Content-Type", ct)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const bin = "application/octet-stream"
	key := "-----BEGIN PRIVATE KEY-----\nTk9UIEEgS0VZ\n-----END PRIVATE KEY-----"
	w := post("name=..%2Fa.txt", bin, []byte("text\n"+key+"\nend"))
	var rep struct {
		ID, Name string
		Found    []struct{ Off, Size int }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil || w.Code != 200 || rep.Name != "a.txt" || len(rep.Found) != 1 || rep.Found[0].Off != 5 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	p := get(h, "/api/file/part?off=5&id="+rep.ID, "localhost", nil)
	if p.Code != 200 || p.Body.String() != key || p.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(p.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("%d %s %v", p.Code, p.Body, p.Header())
	}
	for path, code := range map[string]int{"off=6&id=" + rep.ID: 404, "off=5&id=": 404, "off=5&id=x": 404} {
		if w := get(h, "/api/file/part?"+path, "localhost", nil); w.Code != code {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	for _, c := range []struct {
		query, ct string
		body      []byte
		code      int
	}{{"name=a", "text/plain", []byte("x"), 400}, {"name=a", bin, nil, 400}, {"object=1-2-3-0", bin, nil, 404}} {
		if w := post(c.query, c.ct, c.body); w.Code != c.code {
			t.Errorf("%+v: %d %s", c, w.Code, w.Body)
		}
	}
}

// Лишнее в запросе (пароль или весь хеш) агент не принимает и дальше не шлёт.
func TestPasswordRangeRejectsMoreThanPrefix(t *testing.T) {
	for _, p := range []string{"", "hunter2", "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"} {
		w := get(newAgent(t, ""), "/api/password/range?prefix="+p, "localhost", nil)
		if w.Code != http.StatusBadRequest || p != "" && strings.Contains(w.Body.String(), p) {
			t.Errorf("%q: %d %s", p, w.Code, w.Body)
		}
	}
}

func TestDomainRejects(t *testing.T) {
	h := newAgent(t, "")
	for _, c := range []struct{ ct, body string }{{"text/plain", `{"domain":"example.com"}`}, {"application/json", "x"}, {"application/json", `{"domain":"nas.local"}`},
		{"application/json", `{"domain":"192.168.1.1"}`}, {"application/json", `{"domain":"example.com","selector":"a/b"}`}} {
		r := httptest.NewRequest("POST", "/api/domain", strings.NewReader(c.body))
		r.Host = "localhost"
		r.Header.Set("Content-Type", c.ct)
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", c.body, w.Code, w.Body)
		}
	}
}

// Чужой сайт не может ни прочитать данные, ни запустить что-то на агенте.
func TestForeignSiteIsRejected(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	for name, h := range map[string]http.Handler{"agent": newAgent(t, ""), "ui": NewUI(u, static, "")} {
		for site, want := range map[string]bool{"": true, "none": true, "same-origin": true, "same-site": false, "cross-site": false} {
			w := get(h, "/api/nothing", "localhost:8080", map[string]string{"Sec-Fetch-Site": site})
			if (w.Code != http.StatusForbidden) != want {
				t.Errorf("%s, Sec-Fetch-Site %q: код %d", name, site, w.Code)
			}
		}
		w := get(h, "/", "localhost:8080", map[string]string{"Sec-Fetch-Site": "cross-site"})
		if p := w.Header().Get("Content-Security-Policy"); w.Code != http.StatusOK || !strings.Contains(p, "frame-ancestors 'none'") {
			t.Errorf("%s: страница: код %d, политика %q", name, w.Code, p)
		}
	}
}

func TestEventsDone(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, err := st.InsertEvent(store.Event{Time: time.Now(), Kind: "device", Title: "Новое устройство"})
	if err != nil {
		t.Fatal(err)
	}
	h := NewAgent(collector.New(time.Minute), st, nil, static, "")
	post := func(body string) int {
		r := httptest.NewRequest("POST", "/api/events/done", strings.NewReader(body))
		r.Host = "localhost"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for body, want := range map[string]int{`{}`: 400, `{"ids":[]}`: 400, `{"ids":["x"]}`: 400, fmt.Sprintf(`{"ids":[%d]}`, id): 200} {
		if got := post(body); got != want {
			t.Errorf("%s: код %d, нужен %d", body, got, want)
		}
	}
	events, err := st.EventLog(time.Now().Add(-time.Hour), 0, 10)
	if err != nil || len(events) != 1 || !events[0].Done || !events[0].Read {
		t.Fatalf("%+v %v", events, err)
	}
}
