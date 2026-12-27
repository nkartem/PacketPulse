package phone

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Отправка в три сервиса. Тексты ошибок свои: в ошибках net/http есть полный
// адрес запроса, а в нём токен бота или секретный адрес Slack.

const (
	maxReply    = 1 << 20
	maxTemplate = 900 // тело шаблона WhatsApp до 1024 знаков вместе с постоянным текстом
)

// sendError: почему не отправилось. refused: сервис отказал, повтор с теми же
// настройками не поможет. after: сервис просит подождать.
type sendError struct {
	text    string
	refused bool
	after   time.Duration
}

func (e *sendError) Error() string { return e.text }

func newHTTP() *http.Client {
	return &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (s *Service) send(ctx context.Context, c Conf, name string, lines []string) *sendError {
	switch name {
	case "telegram":
		return s.sendTelegram(ctx, c.Telegram, lines)
	case "slack":
		return s.sendSlack(ctx, c.Slack, lines)
	default:
		return s.sendWhatsApp(ctx, c.WhatsApp, lines)
	}
}

// post отправляет JSON и возвращает код и начало ответа.
func (s *Service) post(ctx context.Context, service, url, bearer string, body any) (int, []byte, *sendError) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, nil, &sendError{text: "не удалось собрать сообщение", refused: true}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return 0, nil, &sendError{text: "неверный адрес " + service, refused: true}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return 0, nil, &sendError{text: "нет связи с " + service}
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		sec, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return resp.StatusCode, reply, &sendError{text: service + " просит подождать, отправим позже", after: time.Duration(min(max(sec, 0), 3600)) * time.Second}
	}
	return resp.StatusCode, reply, nil
}

func refused(service string, code int) *sendError {
	return &sendError{text: fmt.Sprintf("%s не принял сообщение, код ошибки: %d", service, code), refused: true}
}

// ---------- Telegram ----------

type tgReply struct {
	OK          bool            `json:"ok"`
	Description string          `json:"description"`
	Result      json.RawMessage `json:"result"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

func (s *Service) telegram(ctx context.Context, token, method string, body any) (json.RawMessage, *sendError) {
	code, b, err := s.post(ctx, "Telegram", s.tgBase+"/bot"+token+"/"+method, "", body)
	var r tgReply
	parsed := json.Unmarshal(b, &r) == nil
	if err != nil {
		err.after = max(err.after, time.Duration(min(max(r.Parameters.RetryAfter, 0), 3600))*time.Second)
		return nil, err
	}
	switch {
	case parsed && r.OK && code == http.StatusOK:
		return r.Result, nil
	case code == http.StatusUnauthorized, code == http.StatusNotFound:
		return nil, &sendError{text: "Telegram не принял токен бота", refused: true}
	case code == http.StatusConflict:
		return nil, &sendError{text: "этот бот уже занят другой программой, создайте отдельного бота", refused: true}
	case code == http.StatusForbidden, strings.Contains(r.Description, "chat not found"):
		return nil, &sendError{text: "бот не может писать в этот чат: откройте чат с ботом и нажмите Start", refused: true}
	}
	return nil, refused("Telegram", code)
}

func (s *Service) sendTelegram(ctx context.Context, c Telegram, lines []string) *sendError {
	// Без parse_mode: имена устройств из сети не станут разметкой.
	_, err := s.telegram(ctx, c.Token, "sendMessage", map[string]any{"chat_id": c.Chat, "text": "PacketPulse\n" + strings.Join(lines, "\n"),
		"link_preview_options": map[string]bool{"is_disabled": true}})
	return err
}

// Chat: чат, в котором писали боту. Бота может найти кто угодно, поэтому свой
// чат выбирает владелец.
type Chat struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (s *Service) telegramChats(ctx context.Context, token string) ([]Chat, *sendError) {
	raw, err := s.telegram(ctx, token, "getUpdates", map[string]any{"limit": 100, "timeout": 0})
	if err != nil {
		return nil, err
	}
	type chat struct {
		ID       int64  `json:"id"`
		Title    string `json:"title"`
		First    string `json:"first_name"`
		Last     string `json:"last_name"`
		Username string `json:"username"`
	}
	type message struct {
		Chat *chat `json:"chat"`
	}
	var updates []struct {
		Message *message `json:"message"`
		Post    *message `json:"channel_post"`
		Member  *message `json:"my_chat_member"`
	}
	if json.Unmarshal(raw, &updates) != nil {
		return nil, &sendError{text: "непонятный ответ Telegram", refused: true}
	}
	res := []Chat{}
	for _, u := range slices.Backward(updates) { // новые сверху
		for _, m := range []*message{u.Message, u.Post, u.Member} {
			if m == nil || m.Chat == nil {
				continue
			}
			c := m.Chat
			id := strconv.FormatInt(c.ID, 10)
			if len(res) >= 10 || slices.ContainsFunc(res, func(x Chat) bool { return x.ID == id }) {
				continue
			}
			name := cmp.Or(c.Title, strings.TrimSpace(c.First+" "+c.Last))
			if c.Username != "" {
				name = strings.TrimSpace(name + " @" + c.Username)
			}
			res = append(res, Chat{id, cut(clean(cmp.Or(name, id)), 60)})
		}
	}
	return res, nil
}

// ---------- Slack ----------

var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func (s *Service) sendSlack(ctx context.Context, c Slack, lines []string) *sendError {
	path, ok := strings.CutPrefix(c.URL, "https://hooks.slack.com")
	if !ok {
		return &sendError{text: "неверный адрес Slack", refused: true}
	}
	// & < > экранируем: иначе имя устройства могло бы позвать <!channel>.
	code, _, err := s.post(ctx, "Slack", s.slackBase+path, "", map[string]any{"text": slackEscape.Replace("PacketPulse\n" + strings.Join(lines, "\n")),
		"mrkdwn": false, "unfurl_links": false, "unfurl_media": false})
	switch {
	case err != nil:
		return err
	case code == http.StatusOK:
		return nil
	case code == http.StatusForbidden, code == http.StatusNotFound, code == http.StatusGone:
		return &sendError{text: "Slack не принял адрес вебхука: создайте новый", refused: true}
	}
	return refused("Slack", code)
}

// ---------- WhatsApp ----------

// sendWhatsApp шлёт шаблон через официальный Cloud API компании Meta. Просто
// текст туда послать нельзя: вне 24 часов после ответа человека разрешены
// только одобренные шаблоны. Значение в шаблоне пишется одной строкой.
func (s *Service) sendWhatsApp(ctx context.Context, c WhatsApp, lines []string) *sendError {
	type obj = map[string]any
	code, b, err := s.post(ctx, "WhatsApp", s.waBase+"/"+c.PhoneID+"/messages", c.Token, obj{
		"messaging_product": "whatsapp", "to": c.To, "type": "template",
		"template": obj{"name": c.Template, "language": obj{"code": c.Lang},
			"components": []obj{{"type": "body", "parameters": []obj{{"type": "text", "text": cut(strings.Join(lines, " • "), maxTemplate)}}}}}})
	if err == nil && code == http.StatusOK {
		return nil
	}
	var r struct {
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	json.Unmarshal(b, &r) // без кода ошибки скажем код ответа
	no := func(text string) *sendError { return &sendError{text: text, refused: true} }
	switch r.Error.Code {
	case 4, 80007, 130429, 131048, 131056:
		return &sendError{text: "WhatsApp просит подождать, отправим позже"}
	case 190:
		return no("токен WhatsApp неверный или истёк, нужен постоянный токен")
	case 100:
		return no("WhatsApp не узнал Phone number ID или поля шаблона")
	case 131030:
		return no("этого номера нет в списке получателей приложения Meta")
	case 131042:
		return no("в аккаунте Meta не настроена оплата сообщений")
	case 132000, 132012:
		return no("в шаблоне WhatsApp должна быть ровно одна переменная {{1}}")
	case 132001:
		return no("такого шаблона WhatsApp на этом языке нет или он ещё не одобрен")
	}
	if err != nil {
		return err
	}
	return refused("WhatsApp", cmp.Or(r.Error.Code, code))
}
