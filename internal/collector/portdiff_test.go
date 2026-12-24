package collector

import (
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

func tcpPorts(ports ...int) []OpenPort {
	res := []OpenPort{}
	for _, p := range ports {
		res = append(res, describePort(p))
	}
	return res
}

func changesText(cs []PortChange) string {
	s := ""
	for _, c := range cs {
		s += fmt.Sprintf("%d%s %s;", c.Port, c.Proto, c.Kind)
	}
	return s
}

func lastChanges(r DevCheck) string {
	if len(r.PortLog) == 0 || !r.PortLog[0].At.Equal(r.Ports.At) {
		return ""
	}
	return changesText(r.PortLog[0].Changes)
}

func TestComparePorts(t *testing.T) {
	udp := func(p int) OpenPort { return OpenPort{Port: p, Proto: "udp"} }
	prev := &PortScan{
		Ports: append(tcpPorts(22, 53, 80, 443), udp(53), udp(123), udp(161)),
		UDP:   &UDPScan{Silent: []int{1900}},
	}
	cur := &PortScan{
		Ports:   append(tcpPorts(23, 53, 443, 45678), udp(53), udp(1900), udp(5353)),
		UDP:     &UDPScan{Silent: []int{161}},
		refused: map[int]bool{22: true},
	}
	known := func(p int) bool { return p != 45678 }
	want := "22 closed;23 opened;80 silent;123udp closed;161udp silent;1900udp answered;5353udp opened;45678 found;"
	if got := changesText(comparePorts(prev, cur, known)); got != want {
		t.Errorf("получили %s\nнужно    %s", got, want)
	}
	if got := comparePorts(prev, prev, known); len(got) != 0 {
		t.Errorf("одинаковые проверки: %+v", got)
	}
	prev.UDP, prev.Ports = nil, nil // старая версия UDP не проверяла
	if got := changesText(comparePorts(prev, &PortScan{Ports: []OpenPort{udp(53)}, UDP: &UDPScan{}}, known)); got != "53udp found;" {
		t.Error(got)
	}
}

func TestPortHistory(t *testing.T) {
	var r DevCheck
	now := time.Now()
	step := 0
	scan := func(full bool, refused []int, ports ...int) string {
		step++
		s := &PortScan{At: now.Add(time.Duration(step) * time.Hour), Full: full, Ports: tcpPorts(ports...), refused: map[int]bool{}}
		for _, p := range refused {
			s.refused[p] = true
		}
		r.setPorts(s)
		// История должна переживать перезапуск агента.
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		r = DevCheck{}
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		return lastChanges(r)
	}
	if got := scan(false, nil, 80); got != "" || r.PortsPrev != nil {
		t.Errorf("первую проверку сравнивать не с чем: %q", got)
	}
	if got := scan(true, nil, 80, 45678); got != "45678 found;" {
		t.Errorf("порт раньше не проверяли: %q", got)
	}
	if got := scan(false, []int{45678}, 80); got != "45678 closed;" {
		t.Error(got)
	}
	if !slices.Contains(portList(false, r.Ports, r.loggedPorts()...), 45678) {
		t.Error("обычная проверка забыла закрывшийся порт")
	}
	if got := scan(false, nil, 80); got != "" || r.PortsPrev == nil || len(r.PortLog) != 2 {
		t.Errorf("ничего не менялось: %q, записей %d", got, len(r.PortLog))
	}
	if got := scan(false, nil, 80, 45678); got != "45678 opened;" || len(r.newPorts()) != 1 {
		t.Error(got)
	}
	if got := scan(true, nil, 80, 45678, 50000); got != "50000 opened;" {
		t.Errorf("полная проверка уже была, порт был закрыт: %q", got)
	}
	for i := range 2 * portLogMax {
		if i%2 == 0 {
			scan(false, []int{80})
		} else {
			scan(false, nil, 80)
		}
	}
	if len(r.PortLog) != portLogMax {
		t.Errorf("записей %d", len(r.PortLog))
	}

	// После проверки, на которую никто не ответил, сравнивать не с чем.
	r = DevCheck{Ports: &PortScan{At: now, Silent: true}}
	if got := scan(false, nil, 80); got != "" {
		t.Errorf("устройство просто проснулось: %q", got)
	}
}

func TestPortChangesAreLimited(t *testing.T) {
	r := DevCheck{Ports: &PortScan{At: time.Now()}}
	many := make([]int, portChangesMax+7)
	for i := range many {
		many[i] = 20000 + i
	}
	r.setPorts(&PortScan{At: time.Now().Add(time.Hour), Ports: tcpPorts(many...)})
	if d := r.PortLog[0]; len(d.Changes) != portChangesMax || d.More != 7 {
		t.Errorf("%d и ещё %d", len(d.Changes), d.More)
	}
}

func TestPortEvent(t *testing.T) {
	d := Device{IP: "192.168.1.5", Custom: "NAS"}
	r := DevCheck{Ports: &PortScan{At: time.Now(), Ports: tcpPorts(80)}}
	r.setPorts(&PortScan{At: time.Now().Add(time.Hour), Ports: tcpPorts(23, 443)})
	r.setPorts(&PortScan{At: time.Now().Add(2 * time.Hour), Ports: tcpPorts(22, 23, 443, 445)})
	fresh := r.newPorts()
	e := portEvent(d, &r)
	if len(fresh) != 2 || e == nil || e.Kind != "port" {
		t.Fatalf("%+v %+v", fresh, e)
	}
	r.setPorts(&PortScan{At: time.Now().Add(3 * time.Hour), Ports: tcpPorts(22, 23, 443)})
	if e := portEvent(d, &r); e != nil {
		t.Errorf("порт закрылся, уведомлять не о чем: %+v", e)
	}
	r.setPorts(&PortScan{At: time.Now().Add(4 * time.Hour), Ports: tcpPorts(22, 23, 443)})
	if e := portEvent(d, &r); e != nil {
		t.Errorf("повторное уведомление: %+v", e)
	}
}

// Прежде открытый порт проверяем ещё раз и отличаем отказ от молчания.
func TestRecheckPorts(t *testing.T) {
	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	gone, _ := net.Listen("tcp", "127.0.0.1:0")
	pOpen, pGone := port(t, open.Addr().String()), port(t, gone.Addr().String())
	gone.Close()
	prev := &PortScan{Ports: append(tcpPorts(pOpen, pGone), OpenPort{Port: 53, Proto: "udp"})}
	again, refused := recheckPorts(t.Context(), "127.0.0.1", prev, nil)
	if !slices.Equal(again, []int{pOpen}) || !refused[pGone] || len(refused) != 1 {
		t.Errorf("открыт %v, отказ %v", again, refused)
	}
}

func TestScanFindsOpenedAndClosedPorts(t *testing.T) {
	a, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	pA, pB := port(t, a.Addr().String()), port(t, b.Addr().String())
	b.Close()
	list := []int{pA, pB}
	var done atomic.Int64
	r := DevCheck{FullAt: &time.Time{}}
	check := func() {
		s, err := scanDevicePorts(t.Context(), "127.0.0.1", list, r.Ports, false, true, &done)
		if err != nil {
			t.Fatal(err)
		}
		r.setPorts(s)
	}
	check()
	a.Close()
	if b, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", pB)); err != nil {
		t.Skip("порт заняла другая программа")
	}
	check()
	kinds := map[int]string{}
	for _, c := range r.PortLog[0].Changes {
		if c.Proto == "" {
			kinds[c.Port] = c.Kind
		}
	}
	if kinds[pA] != portClosed || kinds[pB] != portOpened {
		t.Errorf("%v", kinds)
	}
}

// Результат проверки из прошлой версии программы читается и сравнивается.
func TestOldCheckResultIsCompared(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := `{"ports":{"at":"2026-01-02T03:04:05Z","full":true,"checked":65535,"silent":false,"ports":[{"port":80,"name":"x","desc":""}]}}`
	if err := st.SaveDevCheck("02:00:00:00:00:01", []byte(old), time.Now()); err != nil {
		t.Fatal(err)
	}
	c := New(time.Second)
	c.initChecks(st, true, nil)
	r := c.checkStatus("02:00:00:00:00:01").DevCheck
	r.setPorts(&PortScan{At: time.Now(), Ports: tcpPorts(80, 45678)})
	if got := lastChanges(r); got != "45678 opened;" {
		t.Error(got)
	}
}
