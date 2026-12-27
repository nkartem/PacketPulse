package collector

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Качество связи: раз в pingEvery пингуем роутер и сервер в интернете.
// Если теряет уже роутер, виноват Wi-Fi или кабель, если только интернет,
// то провайдер.

const (
	pingEvery    = 3 * time.Second
	pingTimeout  = 2 * time.Second
	pingInternet = "1.1.1.1"
)

// listenPing открывает сокет для ICMP. macOS и большинство систем Linux
// разрешают это без прав администратора; где нельзя (net.ipv4.ping_group_range),
// пробуем обычный сырой сокет: ему нужен root или CAP_NET_RAW.
func listenPing() (conn *icmp.PacketConn, raw bool, err error) {
	conn, err = icmp.ListenPacket("udp4", "0.0.0.0")
	if err == nil || runtime.GOOS != "linux" {
		return conn, false, err
	}
	if c, rawErr := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); rawErr == nil {
		return c, true, nil
	}
	return nil, false, err
}

// ping шлёт один ICMP-запрос.
// ok = false: ответа не было. err: запрос не удалось отправить.
func ping(ctx context.Context, addr string, timeout time.Duration) (rtt time.Duration, ok bool, err error) {
	conn, raw, err := listenPing()
	if err != nil {
		return 0, false, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	id, seq := rand.IntN(1<<16), rand.IntN(1<<16)
	var to net.Addr = &net.UDPAddr{IP: net.ParseIP(addr)}
	if raw {
		to = &net.IPAddr{IP: net.ParseIP(addr)}
	} else if a, isUDP := conn.LocalAddr().(*net.UDPAddr); isUDP && runtime.GOOS == "linux" {
		id = a.Port // ядро Linux само ставит в запрос номер сокета вместо нашего
	}
	msg, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("PacketPulse")}}).Marshal(nil)
	if err != nil {
		return 0, false, err
	}
	start := time.Now()
	conn.SetDeadline(start.Add(timeout))
	if _, err := conn.WriteTo(msg, to); err != nil {
		return 0, false, err
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
				return 0, false, nil
			}
			return 0, false, err
		}
		rtt := time.Since(start)
		m, err := icmp.ParseMessage(1, buf[:n]) // 1: номер протокола ICMP
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		// Сюда приходят и ответы на чужие запросы, например команды ping.
		if e, isEcho := m.Body.(*icmp.Echo); isEcho && e.ID == id && e.Seq == seq && addrIP(from) == addr {
			return rtt, true, nil
		}
	}
}

func addrIP(a net.Addr) string {
	switch a := a.(type) {
	case *net.UDPAddr:
		return a.IP.String()
	case *net.IPAddr:
		return a.IP.String()
	}
	return ""
}

// qualityMeter складывает проверки по минутам.
type qualityMeter struct {
	mu   sync.Mutex
	rows map[qualityKey]*store.Quality
}

type qualityKey struct {
	minute int64
	target string
}

func newQualityMeter() *qualityMeter { return &qualityMeter{rows: map[qualityKey]*store.Quality{}} }

func (q *qualityMeter) add(now time.Time, target string, rtt time.Duration, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	minute := now.Truncate(time.Minute)
	k := qualityKey{minute.Unix(), target}
	r := q.rows[k]
	if r == nil {
		r = &store.Quality{Minute: minute, Target: target}
		q.rows[k] = r
	}
	r.Sent++
	if !ok {
		r.Lost++
		return
	}
	ms := float64(rtt) / float64(time.Millisecond)
	r.SumMs += ms
	r.MaxMs = max(r.MaxMs, ms)
}

// take отдаёт накопленное и начинает заново: база сама сложит части минуты.
func (q *qualityMeter) take() []store.Quality {
	q.mu.Lock()
	defer q.mu.Unlock()
	var res []store.Quality
	for _, r := range q.rows {
		res = append(res, *r)
	}
	clear(q.rows)
	return res
}

func (m *Monitor) watchQuality(ctx context.Context) {
	q := newQualityMeter()
	flush := func() {
		if rows := q.take(); len(rows) > 0 {
			logErr("качество связи", m.st.AddQuality(rows))
		}
	}
	lastFlush := time.Now()
	every(ctx, pingEvery, func() {
		iface, gateway := readDefaultRoute()
		if iface == "" || m.c.speedBusy() {
			return // сеть выключена или её занял тест скорости: это не потери
		}
		targets := map[string]string{store.TargetInternet: pingInternet}
		if a, err := netip.ParseAddr(gateway); err == nil && a.Is4() { // у VPN шлюза может не быть
			targets[store.TargetRouter] = gateway
		}
		var wg sync.WaitGroup
		for target, addr := range targets {
			wg.Go(func() {
				start := time.Now()
				rtt, ok, _ := ping(ctx, addr, pingTimeout)
				// Round(0) сравнивает по настенным часам: если Mac спал, замер негоден.
				if ctx.Err() == nil && time.Now().Round(0).Sub(start.Round(0)) < 2*pingTimeout {
					q.add(start, target, rtt, ok)
				}
			})
		}
		wg.Wait()
		if time.Since(lastFlush) >= flushEvery {
			lastFlush = time.Now()
			flush()
		}
	})
	flush()
}

// QualityVerdict это вывод: где проблема. Level: good, wifi, provider, down,
// unknown (плохо, но виновного не узнать) или wait (данных ещё нет).
type QualityVerdict struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

const (
	badLoss       = 0.05 // доля потерь, которую уже заметно в звонках
	badRouterMs   = 50
	badInternetMs = 150
)

// Verdict судит по последним минутам. Роутер виноват, только если плохо и
// дальше него: многие роутеры отвечают на ping неохотно, хотя работают.
func Verdict(router, internet store.Ping) QualityVerdict {
	silent := func(p store.Ping) bool { return p.Lost == p.Sent }
	bad := func(p store.Ping, ms float64) bool {
		return silent(p) || float64(p.Lost) >= badLoss*float64(p.Sent) || *p.AvgMs >= ms
	}
	switch {
	case internet.Sent == 0:
		return QualityVerdict{"wait", "Собираю данные: первые результаты появятся через несколько секунд."}
	case !bad(internet, badInternetMs):
		return QualityVerdict{"good", "Связь хорошая."}
	case silent(router) && silent(internet):
		return QualityVerdict{"down", "Ни роутер, ни интернет не отвечают на ping: связи нет или сеть не пропускает такие проверки."}
	case silent(router):
		return QualityVerdict{"unknown", "Связь с интернетом плохая. Роутер не отвечает на ping, поэтому не видно, кто виноват."}
	case bad(router, badRouterMs):
		return QualityVerdict{"wifi", "Проблема между этим Mac и роутером: слабый Wi-Fi, помехи или кабель."}
	case silent(internet):
		return QualityVerdict{"provider", "Роутер отвечает, а интернет нет: проблема у провайдера или сеть не пропускает ping."}
	}
	return QualityVerdict{"provider", "Связь с роутером хорошая, проблема дальше: у провайдера или в VPN."}
}
