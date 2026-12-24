package collector

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

func startsAt(app, addr, port string, at ...time.Duration) (res []store.ConnStart) {
	for _, d := range at {
		res = append(res, store.ConnStart{App: app, Addr: addr, Port: port, Proto: "tcp4", At: t0.Add(d), Rx: 1, Tx: 2})
	}
	return
}

func every60(n int, jitter func(i int) time.Duration) (res []time.Duration) {
	for i := range n {
		res = append(res, time.Duration(i)*time.Minute+jitter(i))
	}
	return
}

func TestBeacons(t *testing.T) {
	small := func(i int) time.Duration { return time.Duration(i%3) * time.Second }
	slept := every60(20, small)
	for i := 10; i < 20; i++ {
		slept[i] += 5 * time.Hour
	}
	burst := every60(12, small)
	for i := range 12 {
		burst = append(burst, time.Duration(i)*time.Minute+3*time.Second)
	}
	random := []time.Duration{}
	for i, at := 0, time.Duration(0); i < 30; i++ {
		at += time.Duration(10+(i*i*37)%300) * time.Second
		random = append(random, at)
	}
	fast := []time.Duration{}
	for i := range 50 {
		fast = append(fast, time.Duration(i)*6*time.Second)
	}
	for name, c := range map[string]struct {
		starts []store.ConnStart
		want   int
	}{
		"ровно":           {startsAt("A", "203.0.113.5", "4444", every60(12, small)...), 12},
		"Mac спал":        {startsAt("A", "203.0.113.5", "4444", slept...), 20},
		"мало":            {startsAt("A", "203.0.113.5", "4444", every60(8, small)...), 0},
		"вразнобой":       {startsAt("A", "203.0.113.5", "4444", random...), 0},
		"слишком часто":   {startsAt("A", "203.0.113.5", "4444", fast...), 0},
		"внутри Mac":      {startsAt("A", "127.0.0.1", "4444", every60(12, small)...), 0},
		"ничего":          {nil, 0},
		"пачки не мешают": {startsAt("A", "203.0.113.5", "4444", sorted(burst)...), 12},
	} {
		b := Beacons(c.starts)
		if c.want == 0 && len(b) != 0 || c.want > 0 && (len(b) != 1 || b[0].Count != c.want || b[0].Every < 57 || b[0].Every > 63 || !b[0].Odd) {
			t.Errorf("%s: %+v", name, b)
		}
	}
	// Адреса одного сайта меняются, а ритм общий. Обычный порт: без тревоги.
	var starts []store.ConnStart
	for i, s := range startsAt("Mail", "", "443", every60(12, small)...) {
		s.Addr, s.Site = fmt.Sprintf("203.0.113.%d", i+1), "mail.example"
		starts = append(starts, s)
	}
	b := Beacons(starts)
	if len(b) != 1 || b[0].Host != "mail.example" || b[0].Odd || b[0].Rx != 12 {
		t.Fatalf("%+v", b)
	}
	var w beaconWatch
	if ev := w.check(t0, b); len(ev) != 0 {
		t.Errorf("обычный порт: %+v", ev)
	}
	b[0].Odd = true
	if ev := w.check(t0, b); len(ev) != 1 || !strings.Contains(ev[0].Text, "Mail → mail.example:443 · каждые 1 мин, раз: 12") {
		t.Errorf("%+v", ev)
	}
	if ev := w.check(t0.Add(time.Hour), b); len(ev) != 0 {
		t.Errorf("повтор: %+v", ev)
	}
}

func sorted(d []time.Duration) []time.Duration {
	for i := range d {
		for j := i; j > 0 && d[j] < d[j-1]; j-- {
			d[j], d[j-1] = d[j-1], d[j]
		}
	}
	return d
}

func TestPasswordGuessing(t *testing.T) {
	in := func(addr, lport string, rport int) Connection {
		return Connection{Proto: "tcp4", LocalAddr: "192.168.0.2", LocalPort: lport, RemoteAddr: addr, RemotePort: fmt.Sprint(rport), BytesIn: 900}
	}
	var w guessWatch
	n := 0
	for i := range 30 { // один адрес, каждый раз новое соединение, замер видит его дважды
		now := t0.Add(time.Duration(i) * 5 * time.Second)
		for range 2 {
			ev := w.conns(now, []Connection{in("192.168.0.66", "22", 5000+i)})
			if n += len(ev); len(ev) > 0 && !strings.Contains(ev[0].Text, "192.168.0.66 → порт 22 (SSH) · соединений за 5 минут: 10") {
				t.Errorf("%+v", ev)
			}
		}
	}
	if n != 1 {
		t.Errorf("уведомлений %d", n)
	}
	w = guessWatch{}
	for i := range 40 {
		now := t0.Add(time.Duration(i) * time.Second)
		list := []Connection{
			in("192.168.0.9", "22", 7000),                       // одна долгая работа по SSH
			in(fmt.Sprintf("192.168.0.%d", 100+i), "445", 7000), // разные устройства
			in("192.168.0.9", "8080", 6000+i),                   // не вход
			in("127.0.0.1", "22", 6000+i),
		}
		if ev := w.conns(now, list); len(ev) != 0 {
			t.Fatalf("%+v", ev)
		}
	}
	for i := range 20 { // редкие входы: раз в минуту
		if ev := w.conns(t0.Add(time.Duration(i)*time.Minute), []Connection{in("192.168.0.10", "22", 8000+i)}); len(ev) != 0 {
			t.Fatalf("%+v", ev)
		}
	}
	short := func(size uint64) (res []shortFlow) {
		for i := range 12 {
			res = append(res, shortFlow{Proto: "tcp4", LocalAddr: "192.168.0.2", LocalPort: "5900", RemoteAddr: "192.168.0.70", RemotePort: fmt.Sprint(i + 1), First: t0, Rx: size, Tx: size})
		}
		return
	}
	w = guessWatch{}
	if ev := w.flows(t0, short(120)); len(ev) != 0 {
		t.Errorf("отказы: %+v", ev)
	}
	if ev := w.flows(t0, short(900)); len(ev) != 1 {
		t.Errorf("захват: %+v", ev)
	}
}

func TestHTTPAttackEvents(t *testing.T) {
	var w attackWatch
	a := httpAttack{remote: "192.168.0.66", path: "/login", sign: wire.AttackSign{Kind: "sql", Title: "Похоже на SQL-инъекцию", Sample: "секрет"}}
	b := a
	b.out, b.host = true, "shop.example"
	ev := w.check(t0, attackQueue{list: []httpAttack{a, a, b}})
	if len(ev) != 2 || ev[0].Text != "192.168.0.66 → этот Mac · /login" || ev[1].Text != "этот Mac → shop.example · /login" {
		t.Errorf("%+v", ev)
	}
	if ev := w.check(t0.Add(time.Minute), attackQueue{list: []httpAttack{a}}); len(ev) != 0 {
		t.Errorf("повтор: %+v", ev)
	}
}

func TestAttackFloodIsLimited(t *testing.T) {
	var w attackWatch
	n := 0
	for i := range 60 { // каждую минуту сотни новых поддельных адресов
		var q attackQueue
		for j := range maxAttackQueue + 50 {
			q.add(httpAttack{remote: fmt.Sprintf("203.0.%d.%d", i, j), sign: wire.AttackSign{Kind: "sql", Title: "x"}})
		}
		if len(q.list) != maxAttackQueue || !q.lost[false] || q.lost[true] {
			t.Fatalf("очередь %d %v", len(q.list), q.lost)
		}
		if i == 59 { // исходящий признак виден и посреди потока
			q.add(httpAttack{out: true, host: "shop.example", path: "/a", sign: wire.AttackSign{Kind: "sql", Title: "x"}})
		}
		n += len(w.check(t0.Add(time.Duration(i)*time.Minute), q))
	}
	if n != attackPerHour+2 || len(w.muted) > attackPerHour+1 {
		t.Errorf("событий %d, адресов в памяти %d", n, len(w.muted))
	}
	var q attackQueue
	q.add(httpAttack{remote: "203.0.113.9", path: "/a", sign: wire.AttackSign{Kind: "sql", Title: "x"}})
	if ev := w.check(t0.Add(2*time.Hour), q); len(ev) != 1 {
		t.Errorf("через час: %+v", ev)
	}
}

func TestBeaconTextsAreTranslated(t *testing.T) {
	dict, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := os.ReadFile("beacon.go")
	texts := []string{"каждые", "раз", "порт", "соединений за 5 минут", "этот Mac", "Показаны не все. Остальные видны на вкладке «Пакеты», кнопка «Признаки атак»",
		"Много запросов с признаками атак к этому Mac", "Много запросов с признаками атак с этого Mac"}
	for _, m := range regexp.MustCompile(`Title: ("[^"]+")|"\d+": ("[^"]+")`).FindAllStringSubmatch(string(src), -1) {
		s, _ := strconv.Unquote(m[1] + m[2])
		texts = append(texts, s)
	}
	if len(texts) < 10 {
		t.Errorf("текстов %d", len(texts))
	}
	for _, s := range texts {
		if regexp.MustCompile(`[а-яё]`).MatchString(s) && !strings.Contains(string(dict), "\n  "+strconv.Quote(s)+": ") {
			t.Errorf("нет перевода: %s", s)
		}
	}
}
