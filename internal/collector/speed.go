package collector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Тест скорости: скачиваем с публичного сервера Cloudflare и отправляем ему
// ничего не значащие данные в несколько потоков, как делает и страница
// speed.cloudflare.com. Только по кнопке или по расписанию, которое владелец
// включил сам: тест расходует трафик и ненадолго занимает весь канал.

const (
	speedKey     = "speed" // настройка в базе
	speedStreams = 4
	speedRetry   = time.Hour // после неудачи по расписанию
	speedPoll    = time.Minute
	speedStale   = 10 * time.Minute // столько показываем ошибку
	speedPings   = 11
)

var (
	ErrSpeedBusy   = errors.New("тест скорости уже идёт")
	errSpeedNet    = errors.New("сервер теста скорости не ответил: проверьте интернет и попробуйте позже")
	errSpeedLimit  = errors.New("сервер теста скорости просит подождать, попробуйте через несколько минут")
	errSpeedAnswer = errors.New("сервер теста скорости ответил не то, что ожидалось")
)

// speedTest это один замер. Поля вынесены, чтобы тест обошёлся без интернета.
type speedTest struct {
	base    string
	length  time.Duration // сколько длится каждое направление
	warmup  time.Duration // разгон TCP: в счёт не идёт
	down    int64         // не больше стольких байт на приём и на отправку
	up      int64
	chunkDn int64
	chunkUp int64
	ping    func(ctx context.Context) (time.Duration, bool)
	live    func(phase string, mbps float64)
	client  *http.Client
}

func newSpeedTest() *speedTest {
	return &speedTest{
		base: "https://speed.cloudflare.com", length: 8 * time.Second, warmup: 1500 * time.Millisecond,
		down: 250_000_000, up: 100_000_000, chunkDn: 25_000_000, chunkUp: 8_000_000,
		ping: func(ctx context.Context) (time.Duration, bool) {
			rtt, ok, _ := ping(ctx, pingInternet, pingTimeout)
			return rtt, ok
		},
		live: func(string, float64) {},
	}
}

// SpeedMaxMB: сколько мегабайт тест может израсходовать, не больше.
func SpeedMaxMB() int {
	t := newSpeedTest()
	return int((t.down + t.up) / 1_000_000)
}

func (t *speedTest) run(ctx context.Context) (store.Speed, error) {
	res := store.Speed{At: time.Now()}
	// Только HTTP/1.1: в HTTP/2 все потоки шли бы по одному соединению.
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: speedStreams, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	defer tr.CloseIdleConnections()
	t.client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	t.live("ping", 0)
	res.Ping = t.latency(ctx, speedPings)
	if err := t.connect(ctx); err != nil {
		return res, err
	}
	// Пока канал занят, задержка растёт: по ней видно, будет ли тормозить
	// звонок, когда кто-то качает.
	loadCtx, stop := context.WithCancel(ctx)
	loaded := make(chan float64, 1)
	go func() { loaded <- t.latency(loadCtx, 1<<30) }()
	var err error
	if res.Down, err = t.transfer(ctx, "down", t.down, t.chunkDn); err == nil {
		res.Up, err = t.transfer(ctx, "up", t.up, t.chunkUp)
	}
	stop()
	res.Loaded = <-loaded
	if err == nil {
		err = ctx.Err() // агент выходит: замер оборван на середине
	}
	return res, err
}

// latency возвращает обычную (медианную) задержку в мс, 0: ответов не было.
// Среднее портил бы один запрос, на котором просыпался Wi-Fi.
func (t *speedTest) latency(ctx context.Context, n int) float64 {
	var got []time.Duration
	for i := 0; i < n && ctx.Err() == nil; i++ {
		if rtt, ok := t.ping(ctx); ok {
			got = append(got, rtt)
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	if len(got) == 0 {
		return 0
	}
	slices.Sort(got)
	return float64(got[len(got)/2]) / float64(time.Millisecond)
}

// connect заранее открывает соединения, чтобы их установка не попала в счёт.
func (t *speedTest) connect(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	errs := make([]error, speedStreams)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = t.request(ctx, "down", 0, func(int64) {}) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// request передаёт n байт в одну сторону и сообщает о них count: при приёме о
// каждом куске, а при отправке один раз, когда сервер всё получил. Раньше
// нельзя: отданное системе может ещё долго лежать в буфере этого Mac или VPN.
func (t *speedTest) request(ctx context.Context, dir string, n int64, count func(int64)) error {
	method, url, body := http.MethodGet, fmt.Sprintf("%s/__down?bytes=%d", t.base, n), io.Reader(nil)
	if dir == "up" {
		method, url, body = http.MethodPost, t.base+"/__up", io.LimitReader(zeros{}, n)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return errSpeedNet
	}
	req.Header.Set("User-Agent", "PacketPulse")
	if dir == "up" {
		req.ContentLength = n
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return errSpeedNet
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return errSpeedLimit
	default:
		return errSpeedAnswer
	}
	if dir == "up" {
		count(n)
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // дочитываем, чтобы соединение осталось открытым
		return nil
	}
	buf := make([]byte, 64<<10)
	var got int64
	for got <= n {
		k, err := resp.Body.Read(buf)
		got += int64(k)
		count(int64(k))
		if err == io.EOF {
			break
		} else if err != nil {
			return errSpeedNet
		}
	}
	if got != n {
		return errSpeedAnswer // например, страница входа в гостиничный Wi-Fi
	}
	return nil
}

// zeros отдаёт нули без конца: содержимое теста ничего не значит.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// speedMark: сколько байт передано к этому времени.
type speedMark struct {
	at    time.Duration
	bytes int64
}

// transfer гонит данные в одну сторону и возвращает скорость в Мбит/с. Все
// потоки кончают разом, по времени или по объёму: хвост, который дотягивает
// один поток, занизил бы результат.
func (t *speedTest) transfer(ctx context.Context, dir string, limit, chunk int64) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, t.length)
	defer cancel()
	var total, budget atomic.Int64
	budget.Store(limit)
	errs := make([]error, speedStreams)
	var wg sync.WaitGroup
	start := time.Now()
	for i := range errs {
		wg.Go(func() {
			size := chunk
			if dir == "up" {
				size = min(chunk, 128<<10) // растёт, пока кусок уходит быстро
			}
			for ctx.Err() == nil {
				if dir == "up" && budget.Add(-size) < 0 {
					cancel()
					return
				}
				began := time.Now()
				err := t.request(ctx, dir, size, func(n int64) {
					if total.Add(n) >= limit {
						cancel()
					}
				})
				if err != nil {
					if ctx.Err() == nil {
						errs[i] = err
						cancel()
					}
					return
				}
				if time.Since(began) < 300*time.Millisecond {
					size = min(chunk, size*2)
				}
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	marks := []speedMark{{}}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for alive := true; alive; {
		select {
		case <-ctx.Done():
			alive = false
		case <-tick.C:
		}
		marks = append(marks, speedMark{time.Since(start), total.Load()})
		t.live(dir, speedOf(marks[max(0, len(marks)-31):], 0)) // за последние полторы секунды
	}
	<-done
	for _, err := range errs {
		if err != nil {
			return 0, err
		}
	}
	if marks[len(marks)-1].bytes == 0 {
		return 0, errSpeedNet
	}
	if dir == "up" { // кончаем последним подтверждённым куском: недосланные не в счёт
		for len(marks) > 2 && marks[len(marks)-2].bytes == marks[len(marks)-1].bytes {
			marks = marks[:len(marks)-1]
		}
	}
	return speedOf(marks, t.warmup), nil
}

// speedOf считает скорость в Мбит/с после разгона warmup. Если замер вышел
// короткий (быстрый канал успел передать всё), разгон тоже идёт в счёт.
func speedOf(marks []speedMark, warmup time.Duration) float64 {
	first, last := marks[0], marks[len(marks)-1]
	for _, m := range marks {
		if m.at >= warmup {
			if last.at-m.at >= time.Second {
				first = m
			}
			break
		}
	}
	sec := (last.at - first.at).Seconds()
	if sec <= 0 {
		return 0
	}
	return float64(last.bytes-first.bytes) * 8 / 1e6 / sec
}

// ---------- запуск по кнопке и по расписанию ----------

// SpeedConf это расписание: раз в сколько часов, 0: только по кнопке.
type SpeedConf struct {
	Every   int   `json:"every"`
	Changed int64 `json:"changed"` // когда меняли: первый тест через Every часов после этого
}

// speedHours: расписания, которые можно выбрать.
var speedHours = []int{0, 6, 12, 24}

func ValidSpeedEvery(h int) bool { return slices.Contains(speedHours, h) }

// ReadSpeedConf читает расписание из базы. Сначала оно выключено.
func ReadSpeedConf(st *store.Store) (cf SpeedConf, err error) {
	v, err := st.Setting(speedKey)
	if err != nil || v == "" {
		return cf, err
	}
	err = json.Unmarshal([]byte(v), &cf)
	return cf, err
}

func SaveSpeedConf(st *store.Store, cf SpeedConf) error {
	b, err := json.Marshal(cf)
	if err != nil {
		return err
	}
	return st.SetSetting(speedKey, string(b))
}

// Next: когда следующий тест, если прошлый был в last. Нулевое: никогда.
func (cf SpeedConf) Next(last time.Time) time.Time {
	if cf.Every <= 0 {
		return time.Time{}
	}
	if changed := time.Unix(cf.Changed, 0); changed.After(last) {
		last = changed
	}
	return last.Add(time.Duration(cf.Every) * time.Hour)
}

// SpeedStatus это состояние теста для страницы.
type SpeedStatus struct {
	Running bool    `json:"running"`
	Phase   string  `json:"phase,omitempty"` // ping, down, up
	Mbps    float64 `json:"mbps"`            // сейчас, пока тест идёт
	Error   string  `json:"error,omitempty"` // чем кончился прошлый
}

type speedState struct {
	mu     sync.Mutex
	ctx    context.Context // пока жив агент
	st     *store.Store
	status SpeedStatus
	ended  time.Time
	wg     sync.WaitGroup
	test   func() *speedTest
}

func (c *Collector) Speed() SpeedStatus {
	c.speed.mu.Lock()
	defer c.speed.mu.Unlock()
	st := c.speed.status
	if time.Since(c.speed.ended) > speedStale {
		st.Error = "" // старая неудача уже ни о чём не говорит
	}
	return st
}

func (c *Collector) speedBusy() bool { return c.Speed().Running }

// StartSpeed запускает тест в фоне. Ход и результат: Speed и таблица speed.
func (c *Collector) StartSpeed(auto bool) error {
	s := &c.speed
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil || s.ctx.Err() != nil {
		return errSpeedNet // агент ещё не запустился или уже выходит
	}
	if s.status.Running {
		return ErrSpeedBusy
	}
	s.status = SpeedStatus{Running: true, Phase: "ping"}
	t := newSpeedTest()
	if s.test != nil {
		t = s.test()
	}
	t.live = func(phase string, mbps float64) {
		s.mu.Lock()
		s.status.Phase, s.status.Mbps = phase, mbps
		s.mu.Unlock()
	}
	ctx, st := s.ctx, s.st
	s.wg.Go(func() {
		r, err := t.run(ctx)
		if err == nil {
			r.Auto = auto
			err = st.AddSpeed(r)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.status, s.ended = SpeedStatus{}, time.Now()
		if err != nil {
			s.status.Error = err.Error()
		}
	})
	return nil
}

// runSpeed следит за расписанием, пока жив ctx, и дожидается конца теста.
func (c *Collector) runSpeed(ctx context.Context, st *store.Store) {
	s := &c.speed
	s.mu.Lock()
	s.ctx, s.st = ctx, st
	s.mu.Unlock()
	var tried time.Time
	every(ctx, speedPoll, func() {
		cf, err := ReadSpeedConf(st)
		if err != nil || cf.Every <= 0 {
			logErr("расписание теста скорости", err)
			return
		}
		last, err := st.Speeds(1)
		if err != nil {
			logErr("тесты скорости", err)
			return
		}
		var at time.Time
		if len(last) > 0 {
			at = last[0].At
		}
		now := time.Now()
		if now.Before(cf.Next(at)) || now.Sub(tried) < speedRetry || !online(ctx) {
			return
		}
		tried = now
		c.StartSpeed(true) // уже идёт: значит, его запустили кнопкой, он и пойдёт в счёт
	})
	s.mu.Lock() // после этого новый тест уже не начнётся: ctx отменён
	s.mu.Unlock()
	s.wg.Wait()
}

// withoutSpeedTest убирает из строк трафика самого агента, если недавно шёл
// тест скорости: иначе он принял бы свою отправку за необычно большую.
func (c *Collector) withoutSpeedTest(rows []store.Traffic, now time.Time) []store.Traffic {
	s := &c.speed
	s.mu.Lock()
	recent := s.status.Running || !s.ended.IsZero() && now.Sub(s.ended) < 2*time.Minute
	s.mu.Unlock()
	if !recent {
		return rows
	}
	exe, err := os.Executable()
	if err != nil {
		return rows
	}
	self := filepath.Base(exe)
	return slices.DeleteFunc(slices.Clone(rows), func(r store.Traffic) bool { return r.App == self })
}
