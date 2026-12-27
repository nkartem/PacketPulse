// Package phone присылает уведомления на телефон: в Telegram, Slack и WhatsApp.
//
// На телефон уходит то же, что всплывает на Mac (правила в
// internal/collector/rules.go), и по умолчанию только тогда, когда за
// компьютером никого нет. Токены лежат в базе агента: странице они не
// отдаются, в журнал и в тексты ошибок не попадают.
package phone

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/nkartem/PacketPulse/internal/store"
)

const (
	settingKey = "phone" // настройка в базе

	WhenAway   = "away"   // только когда за Mac никого нет
	WhenAlways = "always" // всегда

	awayAfter  = 5 * time.Minute  // столько Mac не трогали: за ним никого нет
	checkEvery = 20 * time.Second // пока есть что отправлять
	msgGap     = time.Minute      // не чаще одного сообщения: событие редко приходит одно
	retryMin   = 30 * time.Second
	retryMax   = 15 * time.Minute
	refusedGap = time.Hour      // сервис отказал: без новых настроек частить незачем
	keepFor    = 24 * time.Hour // старое не присылаем
	maxQueue   = 200
	maxBatch   = 10 // событий в одном сообщении
	maxLine    = 350
)

// Channels: каналы в том порядке, в каком их видит владелец.
var Channels = []string{"telegram", "slack", "whatsapp"}

var (
	ErrBadConf    = ConfError("неверные настройки уведомлений на телефон")
	ErrBadChannel = ConfError("нужен JSON вида {channel}: telegram, slack или whatsapp")
	ErrNotReady   = ConfError("заполните все поля этого канала")
)

// ConfError: дело в том, что прислала страница, а не в связи.
type ConfError string

func (e ConfError) Error() string { return string(e) }

type Telegram struct {
	On    bool   `json:"on"`
	Token string `json:"token"`
	Chat  string `json:"chat"`
	Name  string `json:"name"` // чей это чат, для страницы
}

type Slack struct {
	On  bool   `json:"on"`
	URL string `json:"url"`
}

type WhatsApp struct {
	On       bool   `json:"on"`
	Token    string `json:"token"`
	PhoneID  string `json:"phoneId"`
	To       string `json:"to"`
	Template string `json:"template"`
	Lang     string `json:"lang"`
}

// Conf лежит в базе целиком, вместе с токенами.
type Conf struct {
	When     string   `json:"when"`
	Brief    bool     `json:"brief"` // только заголовки: без имён устройств и программ
	Lang     string   `json:"lang"`
	Telegram Telegram `json:"telegram"`
	Slack    Slack    `json:"slack"`
	WhatsApp WhatsApp `json:"whatsapp"`
}

func (c Conf) on(ch string) bool {
	return map[string]bool{"telegram": c.Telegram.On, "slack": c.Slack.On, "whatsapp": c.WhatsApp.On}[ch] && c.ready(ch)
}

func (c Conf) ready(ch string) bool {
	switch ch {
	case "telegram":
		return c.Telegram.Token != "" && c.Telegram.Chat != ""
	case "slack":
		return c.Slack.URL != ""
	case "whatsapp":
		w := c.WhatsApp
		return w.Token != "" && w.PhoneID != "" && w.To != "" && w.Template != "" && w.Lang != ""
	}
	return false
}

var (
	reTgToken  = regexp.MustCompile(`^\d{5,20}:[A-Za-z0-9_-]{20,100}$`)
	reTgChat   = regexp.MustCompile(`^(-?\d{1,20}|@[A-Za-z0-9_]{4,64})$`)
	reSlackURL = regexp.MustCompile(`^https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+$`)
	reWaToken  = regexp.MustCompile(`^[\x21-\x7e]{20,1000}$`)
	reDigits   = regexp.MustCompile(`^\d{5,25}$`)
	rePhone    = regexp.MustCompile(`^\d{8,15}$`)
	reTemplate = regexp.MustCompile(`^[a-z0-9_]{1,512}$`)
	reLang     = regexp.MustCompile(`^[a-z]{2,3}(_[A-Z]{2})?$`)
)

// check: каждое заполненное поле похоже на настоящее, а включённый канал
// заполнен целиком. Ошибка называет поле, но не его значение.
func (c Conf) check() error {
	for _, f := range []struct {
		v    string
		re   *regexp.Regexp
		what string
	}{
		{c.Telegram.Token, reTgToken, "токен бота не похож на настоящий"},
		{c.Telegram.Chat, reTgChat, "номер чата должен быть числом"},
		{c.Slack.URL, reSlackURL, "адрес должен начинаться с https://hooks.slack.com/services/"},
		{c.WhatsApp.Token, reWaToken, "токен WhatsApp не похож на настоящий"},
		{c.WhatsApp.PhoneID, reDigits, "Phone number ID должен состоять из цифр"},
		{c.WhatsApp.To, rePhone, "номер телефона нужен вместе с кодом страны"},
		{c.WhatsApp.Template, reTemplate, "в имени шаблона могут быть только латинские буквы, цифры и _"},
		{c.WhatsApp.Lang, reLang, "язык шаблона нужен в виде ru или en_US"},
	} {
		if f.v != "" && !f.re.MatchString(f.v) {
			return ConfError(f.what)
		}
	}
	if c.When != WhenAway && c.When != WhenAlways || c.Lang != "ru" && c.Lang != "en" || len(c.Telegram.Name) > 300 {
		return ErrBadConf
	}
	for ch, on := range map[string]bool{"telegram": c.Telegram.On, "slack": c.Slack.On, "whatsapp": c.WhatsApp.On} {
		if on && !c.ready(ch) {
			return ErrNotReady
		}
	}
	return nil
}

// msg: событие, которое ждёт отправки.
type msg struct {
	at          time.Time
	title, text string
}

// line: одна строка сообщения. Имена устройств приходят из сети: управляющие
// и невидимые символы выбрасываем, переносы строк тоже.
func (m msg) line(tr func(string) string, brief bool) string {
	s := tr(m.title)
	if !brief && m.text != "" {
		s += ": " + tr(m.text)
	}
	return cut(m.at.Format("15:04")+" "+clean(s), maxLine)
}

func clean(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// channel: очередь и состояние одного канала.
type channel struct {
	queue []msg
	next  time.Time // раньше не отправлять
	fails int
	sent  time.Time // последняя удачная отправка
	err   string    // чем кончилась последняя неудачная
}

// Service рассылает уведомления. Методы можно вызывать из разных горутин.
type Service struct {
	st *store.Store
	en func(string) string // перевод на английский

	mu      sync.Mutex
	conf    Conf
	pending []msg // ждём, вернётся ли владелец к Mac
	ch      map[string]*channel
	wake    chan struct{}

	// Подменяются в тестах.
	idle           func(context.Context) (time.Duration, bool, error)
	http           *http.Client
	tgBase, waBase string
	slackBase      string
}

// New читает настройки из базы. en переводит текст события на английский.
func New(st *store.Store, en func(string) string) (*Service, error) {
	s := &Service{st: st, en: en, conf: Conf{When: WhenAway, Lang: "ru"}, ch: map[string]*channel{}, wake: make(chan struct{}, 1),
		idle: idleTime, http: newHTTP(), tgBase: "https://api.telegram.org", waBase: "https://graph.facebook.com/v26.0", slackBase: "https://hooks.slack.com"}
	for _, c := range Channels {
		s.ch[c] = &channel{}
	}
	v, err := st.Setting(settingKey)
	if err != nil || v == "" {
		return s, err
	}
	conf := s.conf
	if json.Unmarshal([]byte(v), &conf) != nil || conf.check() != nil {
		return s, ErrBadConf // настройки испорчены: работаем как без них
	}
	s.conf = conf
	return s, nil
}

func (s *Service) tr(c Conf) func(string) string {
	if c.Lang == "en" && s.en != nil {
		return s.en
	}
	return func(t string) string { return t }
}

func (s *Service) active() bool {
	return slices.ContainsFunc(Channels, s.conf.on)
}

// Push ставит событие в очередь и сразу возвращается.
func (s *Service) Push(e store.Event) {
	s.mu.Lock()
	if s.active() {
		s.pending = tail(append(s.pending, msg{time.Now(), e.Title, e.Text}))
	}
	s.mu.Unlock()
	s.poke()
}

func tail(q []msg) []msg { return q[max(0, len(q)-maxQueue):] }

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run работает до отмены контекста. Пока очередь пуста, ничего не запускает.
func (s *Service) Run(ctx context.Context) {
	for {
		var tick <-chan time.Time
		if s.step(ctx, time.Now()) {
			tick = time.After(checkEvery)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-tick:
		}
	}
}

// step разбирает очереди и говорит, осталось ли в них что-то.
func (s *Service) step(ctx context.Context, now time.Time) bool {
	s.release(ctx, now)
	for _, name := range Channels {
		s.deliver(ctx, name, now)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending) > 0 || slices.ContainsFunc(Channels, func(c string) bool { return len(s.ch[c].queue) > 0 })
}

// release решает судьбу новых событий: владелец за Mac и всё увидел, его нет
// или пока непонятно.
func (s *Service) release(ctx context.Context, now time.Time) {
	s.mu.Lock()
	empty, always := len(s.pending) == 0, s.conf.When == WhenAlways
	s.mu.Unlock()
	if empty {
		return
	}
	var idle time.Duration
	var locked bool
	if !always {
		var err error
		if idle, locked, err = s.idle(ctx); err != nil {
			always = true // не смогли узнать: лучше прислать лишнее, чем промолчать
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var wait []msg
	for _, m := range s.pending {
		switch age := now.Sub(m.at); {
		case always, locked, idle >= awayAfter && idle >= age:
			for _, name := range Channels {
				if c := s.ch[name]; s.conf.on(name) {
					c.queue = tail(append(c.queue, m))
				}
			}
		case idle >= age: // после события Mac не трогали, но прошло мало времени
			wait = append(wait, m)
		}
	}
	s.pending = wait
}

// deliver отправляет очередную пачку одного канала.
func (s *Service) deliver(ctx context.Context, name string, now time.Time) {
	s.mu.Lock()
	c, conf := s.ch[name], s.conf
	c.queue = slices.DeleteFunc(c.queue, func(m msg) bool { return now.Sub(m.at) > keepFor })
	if !conf.on(name) {
		c.queue = nil
	}
	if len(c.queue) == 0 || now.Before(c.next) {
		s.mu.Unlock()
		return
	}
	n := min(len(c.queue), maxBatch)
	batch, more := slices.Clone(c.queue[:n]), len(c.queue)-n
	s.mu.Unlock()

	err := s.send(ctx, conf, name, lines(batch, s.tr(conf), conf.Brief, more))

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conf != conf {
		return // настройки поменяли во время отправки: результат уже не о них
	}
	s.result(c, err, now)
	if err == nil {
		// Пока отправляли, очередь могла вырасти и потерять начало.
		c.queue = slices.DeleteFunc(c.queue, func(m msg) bool { return slices.Contains(batch, m) })
	}
}

func (s *Service) result(c *channel, err *sendError, now time.Time) {
	if err == nil {
		c.sent, c.err, c.fails, c.next = now, "", 0, now.Add(msgGap)
		return
	}
	c.err = err.text
	c.fails++
	wait := min(retryMin<<min(c.fails-1, 10), retryMax)
	if err.refused {
		wait = refusedGap
	}
	c.next = now.Add(max(wait, min(err.after, refusedGap)))
}

func lines(batch []msg, tr func(string) string, brief bool, more int) []string {
	res := make([]string, 0, len(batch)+1)
	for _, m := range batch {
		res = append(res, m.line(tr, brief))
	}
	if more > 0 {
		res = append(res, tr("Следующие события придут отдельным сообщением."))
	}
	return res
}

// ---------- для страницы ----------

// ChannelInfo: состояние канала без секретов.
type ChannelInfo struct {
	On    bool       `json:"on"`
	Set   bool       `json:"set"`    // всё заполнено
	Token bool       `json:"secret"` // токен или адрес сохранён
	Sent  *time.Time `json:"sent,omitempty"`
	Error string     `json:"error,omitempty"`
	Wait  int        `json:"wait,omitempty"` // событий в очереди

	Chat     string `json:"chat,omitempty"`
	Name     string `json:"name,omitempty"`
	PhoneID  string `json:"phoneId,omitempty"`
	To       string `json:"to,omitempty"`
	Template string `json:"template,omitempty"`
	Lang     string `json:"lang,omitempty"`
}

type Info struct {
	Active   bool                   `json:"active"` // включён хотя бы один канал
	When     string                 `json:"when"`
	Brief    bool                   `json:"brief"`
	Channels map[string]ChannelInfo `json:"channels"`
}

func (s *Service) Info() Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.conf
	res := Info{Active: s.active(), When: c.When, Brief: c.Brief, Channels: map[string]ChannelInfo{
		"telegram": {Token: c.Telegram.Token != "", Chat: c.Telegram.Chat, Name: c.Telegram.Name},
		"slack":    {Token: c.Slack.URL != ""},
		"whatsapp": {Token: c.WhatsApp.Token != "", PhoneID: c.WhatsApp.PhoneID, To: c.WhatsApp.To, Template: c.WhatsApp.Template, Lang: c.WhatsApp.Lang},
	}}
	for name, i := range res.Channels {
		q := s.ch[name]
		i.On, i.Set, i.Error, i.Wait = c.on(name), c.ready(name), q.err, len(q.queue)
		if !q.sent.IsZero() {
			i.Sent = &q.sent
		}
		res.Channels[name] = i
	}
	return res
}

// Patch: что поменять. Пустой токен значит «оставить прежний».
type Patch struct {
	When     *string   `json:"when"`
	Brief    *bool     `json:"brief"`
	Lang     *string   `json:"lang"`
	Telegram *Telegram `json:"telegram"`
	Slack    *Slack    `json:"slack"`
	WhatsApp *WhatsApp `json:"whatsapp"`
	Forget   string    `json:"forget"` // удалить настройки канала вместе с токеном
}

func (s *Service) Save(p Patch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.conf
	if p.When != nil {
		c.When = *p.When
	}
	if p.Brief != nil {
		c.Brief = *p.Brief
	}
	if p.Lang != nil {
		c.Lang = *p.Lang
	}
	var touched []string
	if t := p.Telegram; t != nil {
		t.Token, t.Chat = cmp.Or(strings.TrimSpace(t.Token), c.Telegram.Token), strings.TrimSpace(t.Chat)
		c.Telegram, touched = *t, append(touched, "telegram")
	}
	if t := p.Slack; t != nil {
		t.URL = cmp.Or(strings.TrimSpace(t.URL), c.Slack.URL)
		c.Slack, touched = *t, append(touched, "slack")
	}
	if t := p.WhatsApp; t != nil {
		t.Token = cmp.Or(strings.TrimSpace(t.Token), c.WhatsApp.Token)
		t.PhoneID, t.Template, t.Lang = strings.TrimSpace(t.PhoneID), strings.TrimSpace(t.Template), strings.TrimSpace(t.Lang)
		t.To = strings.NewReplacer("+", "", " ", "", "-", "", "(", "", ")", "").Replace(t.To)
		c.WhatsApp, touched = *t, append(touched, "whatsapp")
	}
	switch p.Forget {
	case "":
	case "telegram":
		c.Telegram = Telegram{}
	case "slack":
		c.Slack = Slack{}
	case "whatsapp":
		c.WhatsApp = WhatsApp{}
	default:
		return ErrBadChannel
	}
	if p.Forget != "" {
		touched = append(touched, p.Forget)
	}
	if err := c.check(); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := s.st.SetSetting(settingKey, string(b)); err != nil {
		return err
	}
	s.conf = c
	for _, name := range touched { // прежняя ошибка и пауза были о старых настройках
		s.ch[name] = &channel{queue: s.ch[name].queue}
	}
	if !s.active() {
		s.pending = nil
	}
	s.poke()
	return nil
}

// Test сразу отправляет проверочное сообщение, даже если канал выключен.
func (s *Service) Test(ctx context.Context, name string) error {
	if !slices.Contains(Channels, name) {
		return ErrBadChannel
	}
	s.mu.Lock()
	conf := s.conf
	s.mu.Unlock()
	if !conf.ready(name) {
		return ErrNotReady
	}
	err := s.send(ctx, conf, name, []string{s.tr(conf)("Проверка связи: уведомления PacketPulse работают.")})
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conf == conf {
		s.result(s.ch[name], err, time.Now())
	}
	if err != nil {
		return err
	}
	return nil
}

// Chats: кто писал боту. token пустой: взять сохранённый.
func (s *Service) Chats(ctx context.Context, token string) ([]Chat, error) {
	s.mu.Lock()
	token = cmp.Or(strings.TrimSpace(token), s.conf.Telegram.Token)
	s.mu.Unlock()
	if !reTgToken.MatchString(token) {
		return nil, Conf{Telegram: Telegram{Token: cmp.Or(token, "-")}}.check()
	}
	chats, err := s.telegramChats(ctx, token)
	if err != nil {
		return nil, err
	}
	return chats, nil
}
