package collector

import (
	"os"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

var t0 = time.Date(2026, 12, 11, 16, 30, 0, 0, time.UTC)

func testConn(port, remote string, in, out uint64) Connection {
	return Connection{PID: 7, Process: "chrome", App: "Chrome", Proto: "tcp4", LocalAddr: "192.168.0.2", LocalPort: port,
		RemoteAddr: remote, RemotePort: "443", Interface: "en0", State: "Established", BytesIn: in, BytesOut: out}
}

func total(rows []store.Traffic) (rx, tx, inet uint64) {
	for _, r := range rows {
		rx, tx, inet = rx+r.Rx, tx+r.Tx, inet+r.TxInet
	}
	return
}

func TestSamplerCountsOnlyNewBytes(t *testing.T) {
	s := newSampler()
	s.add(t0, []Connection{testConn("1", "1.1.1.1", 1000, 1000)}) // было до запуска агента
	s.add(t0.Add(time.Second), []Connection{
		testConn("1", "1.1.1.1", 1010, 1001),
		testConn("2", "192.168.0.9", 300, 30)}) // новое соединение считается целиком
	traffic, conns := s.take(t0.Add(time.Second))
	if rx, tx, inet := total(traffic); rx != 310 || tx != 31 || inet != 1 {
		t.Errorf("rx=%d tx=%d inet=%d, нужно 310, 31, 1", rx, tx, inet)
	}
	if len(conns) != 2 {
		t.Errorf("в журнале %d, нужно 2", len(conns))
	}
	if traffic, conns := s.take(t0.Add(time.Second)); len(traffic)+len(conns) != 0 {
		t.Error("второй раз те же данные отдавать нельзя")
	}
}

// Закрытое соединение остаётся в журнале, а трафик не уходит в минус.
func TestSamplerKeepsClosedConnection(t *testing.T) {
	s := newSampler()
	s.add(t0, nil)
	s.add(t0.Add(1*time.Second), []Connection{testConn("1", "1.1.1.1", 500, 50)})
	_, first := s.take(t0.Add(time.Second))
	s.add(t0.Add(2*time.Second), nil)
	_, second := s.take(t0.Add(2 * time.Second))
	if len(first) != 1 || len(second) != 1 || first[0] != second[0] {
		t.Fatalf("должна обновиться та же запись: %v %v", first, second)
	}
	if c := second[0]; c.Open || c.Rx != 500 || !c.Last.Equal(t0.Add(time.Second)) {
		t.Errorf("%+v", c)
	}
	s.add(t0.Add(5*time.Minute), nil)
	s.take(t0.Add(5 * time.Minute))
	if len(s.conns) != 0 {
		t.Error("старые соединения должны освобождать память")
	}
}

func TestSamplerSkipsLoopbackAndListeners(t *testing.T) {
	s := newSampler()
	s.add(t0, nil)
	lo, self, udp := testConn("1", "127.0.0.1", 9, 9), testConn("2", "192.168.0.2", 9, 9), testConn("3", "*", 9, 9)
	lo.Interface, self.Interface = "lo0", "lo0"
	s.add(t0.Add(time.Second), []Connection{lo, self, udp})
	traffic, conns := s.take(t0.Add(time.Second))
	if rx, _, _ := total(traffic); rx != 9 || len(conns) != 0 {
		t.Errorf("rx=%d (нужно 9, только UDP-сокет), журнал %d (нужно 0)", rx, len(conns))
	}
}

func TestSamplerCounterReset(t *testing.T) {
	s := newSampler()
	s.add(t0, []Connection{testConn("1", "1.1.1.1", 1000, 0)})
	s.add(t0.Add(time.Second), []Connection{testConn("1", "1.1.1.1", 40, 0)}) // порт заняло новое соединение
	traffic, _ := s.take(t0.Add(time.Second))
	if rx, _, _ := total(traffic); rx != 40 {
		t.Errorf("rx=%d, нужно 40", rx)
	}
}

// Соединения, которые успели закрыться между замерами, видит только захват.
func TestSamplerAddsMissedShortFlows(t *testing.T) {
	s := newSampler()
	s.add(t0, []Connection{testConn("1", "1.1.1.1", 5, 5)})
	short := func(port string) shortFlow {
		return shortFlow{Proto: "tcp4", LocalAddr: "192.168.0.2", LocalPort: port, RemoteAddr: "1.1.1.1", RemotePort: "443", First: t0, Last: t0, Rx: 3, Site: "example.com"}
	}
	s.addShort([]shortFlow{short("1"), short("2")})
	_, conns := s.take(t0.Add(time.Second))
	n := 0
	for _, c := range conns {
		if c.App == "" {
			n++
			if c.Site != "example.com" || c.Rx != 3 || c.Open {
				t.Errorf("%+v", c)
			}
		}
	}
	if n != 1 {
		t.Errorf("добавлено %d, нужно 1: первое соединение уже есть в журнале", n)
	}
}

// Проверки связи самого агента идут каждые 10 секунд и засоряли бы журнал.
func TestSamplerHidesOwnChecks(t *testing.T) {
	s := newSampler()
	s.add(t0, nil)
	own := testConn("1", "1.1.1.1", 10, 10)
	own.PID = os.Getpid()
	s.add(t0.Add(time.Second), []Connection{own})
	check := shortFlow{Proto: "tcp4", LocalPort: "9", RemoteAddr: "8.8.8.8", RemotePort: "443", First: t0, Last: t0}
	withSite := check
	withSite.Site = "dns.google" // настоящее обращение программы
	s.addShort([]shortFlow{check, withSite})
	if _, conns := s.take(t0.Add(time.Second)); len(conns) != 1 || conns[0].Site != "dns.google" {
		t.Errorf("в журнале %d записей, нужна одна", len(conns))
	}
}
