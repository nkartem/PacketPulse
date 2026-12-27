package phone

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

const testToken = "123456:test-token-test-token-0"

type call struct {
	path, auth string
	body       map[string]any
}

// service: рассылка с пустой базой и поддельными сервисами. reply отвечает за них.
func service(t *testing.T, reply func(w http.ResponseWriter, r *http.Request)) (*Service, *[]call) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	calls := &[]call{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := call{path: r.URL.Path, auth: r.Header.Get("Authorization")}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &c.body)
		*calls = append(*calls, c)
		reply(w, r)
	}))
	t.Cleanup(srv.Close)
	s, err := New(st, strings.ToUpper)
	if err != nil {
		t.Fatal(err)
	}
	s.tgBase, s.slackBase, s.waBase = srv.URL, srv.URL, srv.URL
	return s, calls
}

func ok(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"ok":true,"result":[]}`) }

func save(t *testing.T, s *Service, p Patch) {
	t.Helper()
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
}

func telegramOn(t *testing.T, s *Service) {
	save(t, s, Patch{Telegram: &Telegram{On: true, Token: testToken, Chat: "42", Name: "Я"}})
}

func TestAway(t *testing.T) {
	for name, tc := range map[string]struct {
		idle   time.Duration
		locked bool
		err    error
		after  time.Duration // сколько прошло после события
		sent   int
		left   bool
	}{
		"экран заблокирован":           {locked: true, sent: 1},
		"давно нет за Mac":             {idle: time.Hour, after: time.Second, sent: 1},
		"только что был":               {idle: 2 * time.Minute, after: time.Minute, left: true},
		"вернулся после события":       {idle: time.Second, after: time.Minute},
		"не удалось узнать":            {err: errors.New("x"), sent: 1},
		"подождали, никто не вернулся": {idle: 6 * time.Minute, after: 5 * time.Minute, sent: 1},
	} {
		t.Run(name, func(t *testing.T) {
			s, calls := service(t, ok)
			s.idle = func(context.Context) (time.Duration, bool, error) { return tc.idle, tc.locked, tc.err }
			telegramOn(t, s)
			s.Push(store.Event{Title: "Событие"})
			left := s.step(t.Context(), time.Now().Add(tc.after))
			if len(*calls) != tc.sent || left != tc.left {
				t.Fatalf("отправлено %d, осталось %v", len(*calls), left)
			}
		})
	}
}

func TestQuietWithoutChannels(t *testing.T) {
	s, calls := service(t, ok)
	s.idle = func(context.Context) (time.Duration, bool, error) { t.Fatal("не нужно"); return 0, false, nil }
	s.Push(store.Event{Title: "Событие"})
	if s.step(t.Context(), time.Now()) || len(*calls) != 0 {
		t.Fatal("каналов нет, а очередь есть")
	}
}

func TestBatchAndGap(t *testing.T) {
	s, calls := service(t, ok)
	telegramOn(t, s)
	save(t, s, Patch{When: new(WhenAlways)})
	for range maxBatch + 3 {
		s.Push(store.Event{Title: "Событие", Text: "строка\nдве\u202e"})
	}
	now := time.Now()
	s.step(t.Context(), now)
	s.step(t.Context(), now.Add(time.Second)) // рано
	if len(*calls) != 1 {
		t.Fatalf("сообщений: %d", len(*calls))
	}
	text := (*calls)[0].body["text"].(string)
	if n := strings.Count(text, "Событие: строка две"); n != maxBatch || strings.Contains(text, "\u202e") {
		t.Fatalf("%q", text)
	}
	if s.step(t.Context(), now.Add(msgGap)) || len(*calls) != 2 {
		t.Fatal("остаток не ушёл")
	}
}

func TestRetry(t *testing.T) {
	code := http.StatusBadGateway
	s, calls := service(t, func(w http.ResponseWriter, r *http.Request) {
		if code != 200 {
			w.WriteHeader(code)
			return
		}
		ok(w, r)
	})
	telegramOn(t, s)
	save(t, s, Patch{When: new(WhenAlways)})
	s.Push(store.Event{Title: "Событие"})
	now := time.Now()
	s.step(t.Context(), now)
	if s.Info().Channels["telegram"].Error == "" {
		t.Fatal("ошибки не видно")
	}
	code = http.StatusUnauthorized
	s.step(t.Context(), now.Add(retryMin))
	s.step(t.Context(), now.Add(retryMin+retryMax)) // отказ: пауза час
	if len(*calls) != 2 {
		t.Fatalf("попыток: %d", len(*calls))
	}
	// Новые настройки снимают паузу.
	code = 200
	telegramOn(t, s)
	if s.step(t.Context(), now.Add(retryMin+retryMax)) || s.Info().Channels["telegram"].Error != "" {
		t.Fatal("не отправилось после исправления")
	}
	// Старое не присылаем.
	s.Push(store.Event{Title: "Событие"})
	n := len(*calls)
	if s.step(t.Context(), now.Add(keepFor+time.Hour)) || len(*calls) != n {
		t.Fatal("ушло событие старше суток")
	}
}

func TestSlackAndWhatsApp(t *testing.T) {
	s, calls := service(t, ok)
	save(t, s, Patch{When: new(WhenAlways), Lang: new("en"),
		Slack:    &Slack{On: true, URL: "https://hooks.slack.com/services/T0/B0/test"},
		WhatsApp: &WhatsApp{On: true, Token: strings.Repeat("t", 30), PhoneID: "100000000001", To: "+1 (555) 000-0000", Template: "packetpulse_alert", Lang: "ru"}})
	s.Push(store.Event{Title: "порт", Text: "<!channel> a&b"})
	s.Push(store.Event{Title: "порт"})
	s.step(t.Context(), time.Now())
	if len(*calls) != 2 {
		t.Fatalf("сообщений: %d", len(*calls))
	}
	if text := (*calls)[0].body["text"].(string); !strings.Contains(text, "ПОРТ: &lt;!CHANNEL&gt; A&amp;B") {
		t.Fatalf("Slack: %q", text)
	}
	wa := (*calls)[1]
	b, _ := json.Marshal(wa.body)
	if wa.path != "/100000000001/messages" || wa.auth != "Bearer "+strings.Repeat("t", 30) || wa.body["to"] != "15550000000" || strings.Contains(string(b), `\n`) {
		t.Fatalf("WhatsApp: %s %s", wa.path, b)
	}
}

func TestBrief(t *testing.T) {
	s, calls := service(t, ok)
	telegramOn(t, s)
	save(t, s, Patch{When: new(WhenAlways), Brief: new(true)})
	s.Push(store.Event{Title: "Новое устройство", Text: "секрет"})
	s.step(t.Context(), time.Now())
	if text := (*calls)[0].body["text"].(string); strings.Contains(text, "секрет") || !strings.Contains(text, "Новое устройство") {
		t.Fatalf("%q", text)
	}
}

// Токен не должен попасть ни на страницу, ни в текст ошибки.
func TestSecretsStayInside(t *testing.T) {
	s, _ := service(t, ok)
	telegramOn(t, s)
	b, _ := json.Marshal(s.Info())
	if strings.Contains(string(b), "test-token") {
		t.Fatal("токен виден странице")
	}
	s.tgBase = "http://127.0.0.1:1" // связи нет
	if err := s.Test(t.Context(), "telegram"); err == nil || strings.Contains(err.Error(), "test-token") {
		t.Fatalf("ошибка: %v", err)
	}
	if err := s.Save(Patch{Telegram: &Telegram{Token: "плохой-test-token"}}); err == nil || strings.Contains(err.Error(), "test-token") {
		t.Fatalf("ошибка: %v", err)
	}
	// Перенаправление не уносит токен на другой адрес.
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	from := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer from.Close()
	s.tgBase = from.URL
	if err := s.Test(t.Context(), "telegram"); err == nil || hit {
		t.Fatal("пошли по перенаправлению")
	}
}

func TestSave(t *testing.T) {
	s, _ := service(t, ok)
	for name, p := range map[string]Patch{
		"чужой адрес":    {Slack: &Slack{On: true, URL: "https://hooks.slack.com.example.com/services/T0/B0/test"}},
		"адрес с портом": {Slack: &Slack{URL: "https://hooks.slack.com:1@example.com/services/T0/B0/test"}},
		"включён пустой": {Telegram: &Telegram{On: true}},
		"путь в номере":  {WhatsApp: &WhatsApp{PhoneID: "1/../2"}},
		"режим":          {When: new("иногда")},
		"канал":          {Forget: "email"},
		"перевод строки": {WhatsApp: &WhatsApp{Token: strings.Repeat("t", 30) + "\nX: y"}},
	} {
		var bad ConfError
		if err := s.Save(p); !errors.As(err, &bad) {
			t.Errorf("%s: %v", name, err)
		}
	}
	telegramOn(t, s)
	save(t, s, Patch{Telegram: &Telegram{On: true, Chat: "43"}}) // токен прежний
	again, err := New(s.st, nil)
	if err != nil || again.conf.Telegram.Token != testToken || again.conf.Telegram.Chat != "43" {
		t.Fatalf("после перезапуска: %+v %v", again.conf.Telegram, err)
	}
	save(t, s, Patch{Forget: "telegram"})
	if v, _ := s.st.Setting(settingKey); strings.Contains(v, "test-token") {
		t.Fatal("токен остался в базе")
	}
}

func TestChats(t *testing.T) {
	s, calls := service(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"ok":true,"result":[
			{"message":{"chat":{"id":42,"first_name":"Имя","username":"user"}}},
			{"message":{"chat":{"id":42,"first_name":"Имя","username":"user"}}},
			{"message":{"chat":{"id":-100,"title":"Группа"}}}]}`)
	})
	chats, err := s.Chats(t.Context(), testToken)
	if err != nil || len(chats) != 2 || chats[0] != (Chat{"-100", "Группа"}) || chats[1] != (Chat{"42", "Имя @user"}) {
		t.Fatalf("%v %v", chats, err)
	}
	if _, err := s.Chats(t.Context(), "../x"); err == nil || len(*calls) != 1 {
		t.Fatal("запрос с неверным токеном")
	}
}

func TestEnglish(t *testing.T) {
	en := English(fstest.MapFS{"i18n-en.js": {Data: []byte("const I18N_EN = {\n  \"Порт\": \"Port\",\n  \"Порт открыт\": \"Port \\\"open\\\"\",\n  \"и\": \"and\",\n};\n")}})
	if got := en("Порт открыт и Порты: или Порт"); got != `Port "open" and Порты: или Port` {
		t.Fatalf("%q", got)
	}
}

func TestIdleTime(t *testing.T) {
	if d, _, err := idleTime(t.Context()); err == nil && d < 0 {
		t.Fatal(d)
	}
}
