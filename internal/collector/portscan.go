package collector

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
)

// Проверка портов одного устройства: какие открыты, что за сервис на них и
// какая версия программы. Агент только открывает соединение и читает, что
// сервис говорит о себе сам. Паролей не подбирает, уязвимости не применяет.

// OpenPort это открытый порт с описанием.
type OpenPort struct {
	Port     int       `json:"port"`
	Proto    string    `json:"proto,omitempty"` // udp, пусто: TCP
	Name     string    `json:"name"`
	Desc     string    `json:"desc"`
	Risk     string    `json:"risk,omitempty"`     // warn, bad
	Banner   string    `json:"banner,omitempty"`   // что сервис сказал о себе
	Title    string    `json:"title,omitempty"`    // заголовок веб-страницы
	Products []Product `json:"products,omitempty"` // распознанные программы

	badRequest bool // веб-сервер ответил кодом 400
}

// PortScan это результат проверки портов.
type PortScan struct {
	At      time.Time  `json:"at"`
	Full    bool       `json:"full"`          // все 65535 портов TCP
	Checked int        `json:"checked"`       // сколько портов TCP проверили
	Silent  bool       `json:"silent"`        // не ответил ни один порт, даже отказом
	Ports   []OpenPort `json:"ports"`         // TCP, затем UDP
	UDP     *UDPScan   `json:"udp,omitempty"` // nil: результат старой версии, UDP не проверяли

	refused map[int]bool // прежде открытые порты TCP, которые теперь отвечают отказом
}

const (
	quickTimeout = time.Second
	quickWorkers = 64
	fullTimeout  = 600 * time.Millisecond
	fullWorkers  = 128
	allPorts     = 65535

	recheckTimeout = 2 * time.Second
)

const webAppName = "Веб-приложение" // незнакомый порт, на котором ответил веб-сервер

// portList возвращает порты для проверки. В обычную проверку входят и те, что
// нашла прошлая: иначе находки полной проверки пропадали бы на следующий день.
// extra: порты, о которых устройство сообщило само.
func portList(full bool, prev *PortScan, extra ...int) []int {
	if full {
		res := make([]int, allPorts)
		for i := range res {
			res[i] = i + 1
		}
		return res
	}
	set := map[int]bool{}
	for p := range knownPorts {
		set[p] = true
	}
	if prev != nil {
		for _, p := range prev.Ports {
			if p.Proto == "" {
				set[p.Port] = true
			}
		}
	}
	for _, p := range extra {
		if p > 0 {
			set[p] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// dialPorts пробует открыть каждый порт. answered: сколько портов хоть как-то
// ответили (открыт или отказ); остальные молчат, обычно из-за брандмауэра.
func dialPorts(ctx context.Context, ip string, ports []int, workers int, timeout time.Duration, done *atomic.Int64) (open []int, answered int) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(workers, len(ports)) {
		wg.Go(func() {
			for p := range next {
				err := dialPort(ctx, ip, p, timeout)
				mu.Lock()
				if err == nil {
					open = append(open, p)
				}
				if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
					answered++
				}
				mu.Unlock()
				done.Add(1)
			}
		})
	}
feed:
	for _, p := range ports {
		select {
		case next <- p:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
	slices.Sort(open)
	return open, answered
}

func dialPort(ctx context.Context, ip string, port int, timeout time.Duration) error {
	for try := 0; ; try++ {
		conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		if err == nil {
			conn.Close()
			return nil
		}
		// Не хватило ресурсов у самого Mac: это не ответ устройства, повторяем.
		if try < 3 && (errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EADDRNOTAVAIL)) {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		return err
	}
}

// recheckPorts ещё раз, без спешки, пробует порты, которые были открыты в
// прошлую проверку, а сейчас не открылись: одиночный пакет мог потеряться.
func recheckPorts(ctx context.Context, ip string, prev *PortScan, open []int) (again []int, refused map[int]bool) {
	refused = map[int]bool{}
	if prev == nil {
		return nil, refused
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, p := range prev.Ports {
		if p.Proto != "" || slices.Contains(open, p.Port) {
			continue
		}
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			err := dialPort(ctx, ip, p.Port, recheckTimeout)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				again = append(again, p.Port)
			} else if errors.Is(err, syscall.ECONNREFUSED) {
				refused[p.Port] = true
			}
		})
	}
	wg.Wait()
	return again, refused
}

// scanDevicePorts проверяет порты и узнаёт, что на открытых работает. prev:
// прошлая проверка, nil: её не было.
func scanDevicePorts(ctx context.Context, ip string, ports []int, prev *PortScan, full, printer bool, done *atomic.Int64) (*PortScan, error) {
	workers, timeout := quickWorkers, quickTimeout
	if full {
		workers, timeout = fullWorkers, fullTimeout
	}
	open, answered := dialPorts(ctx, ip, ports, workers, timeout, done)
	again, refused := recheckPorts(ctx, ip, prev, open)
	open = append(open, again...)
	slices.Sort(open)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Принтер может напечатать любой запрос, пришедший на незнакомый порт.
	printer = printer || slices.Contains(open, 9100) || slices.Contains(open, 515)
	res := &PortScan{At: time.Now(), Full: full, Checked: len(ports), Silent: answered+len(again)+len(refused) == 0,
		Ports: make([]OpenPort, len(open)), refused: refused}
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, p := range open {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			res.Ports[i] = identifyPort(ctx, ip, p, printer)
		})
	}
	wg.Wait()
	udp, sum := scanUDP(ctx, ip, udpServices, done)
	res.Ports, res.UDP = append(res.Ports, udp...), sum
	res.Silent = res.Silent && len(udp) == 0 && sum.Closed == 0
	return res, ctx.Err()
}

// ---------- что работает на порту ----------

func identifyPort(ctx context.Context, ip string, port int, printer bool) OpenPort {
	op := describePort(port)
	k, known := knownPorts[port]
	probe := k.probe
	if !known && printer || port > 9100 && port < 9110 {
		probe = probeNone
	}
	var text string // всё, что сказал сервис: в нём ищем программу и версию
	switch {
	case probe == probeNone:
		return op
	case port == 53:
		return op // версию DNS узнаём по UDP, см. udpServices
	case probe == probeHTTP || probe == probeTLS:
		text = op.askWeb(ctx, ip, probe == probeTLS)
	default:
		text = readBanner(ctx, ip, port)
		op.Banner = cleanBanner(text)
		if text == "" && !known {
			if text = op.askWeb(ctx, ip, false); text == "" || op.badRequest {
				if t := op.askWeb(ctx, ip, true); t != "" { // сервер с TLS отвечает на простой HTTP кодом 400
					text = t
				}
			}
			if text != "" {
				op.Name, op.Desc = webAppName, "Веб-сервер программы, часто для разработки или умного дома."
			}
		} else if strings.HasPrefix(text, "SSH-") && !known {
			op.Name, op.Desc = knownPorts[22].name, knownPorts[22].desc
		}
	}
	if !known && strings.Contains(text, "Samsung AllShare") {
		op.Name, op.Desc = "Samsung AllShare (DLNA)", "Показ фото и видео с телефона или компьютера на телевизоре."
	}
	op.Products = findProducts(text)
	return op
}

// readBanner ждёт, не представится ли сервис сам, и ничего не отправляет.
func readBanner(ctx context.Context, ip string, port int) string {
	conn, err := (&net.Dialer{Timeout: quickTimeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	return string(buf[:n])
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// askWeb запрашивает главную страницу. По переходам не идёт: чужое устройство
// не должно отправлять агента (он бывает под root) на другие адреса.
func (op *OpenPort) askWeb(ctx context.Context, ip string, useTLS bool) string {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(ip, strconv.Itoa(op.Port))), nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "PacketPulse")
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			// Сертификаты домашних устройств самоподписанные, а старые устройства
			// умеют только TLS 1.0. Секретов мы не отправляем, нужна только версия.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if m := reTitle.FindSubmatch(body); m != nil {
		op.Title = cleanBanner(string(m[1]))
	}
	text := strings.TrimSpace(resp.Header.Get("Server") + " " + resp.Header.Get("X-Powered-By"))
	op.Banner, op.badRequest = cleanBanner(text), resp.StatusCode == http.StatusBadRequest
	if text == "" {
		return "HTTP" // ответил, но не представился
	}
	return text
}

// cleanBanner оставляет одну короткую печатную строку.
func cleanBanner(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == unicode.ReplacementChar:
			return -1
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120]) + "…"
	}
	return s
}
