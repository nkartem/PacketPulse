package collector

import (
	"net"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// sampler превращает замеры всех соединений (дважды в секунду) в трафик по
// минутам и в записи журнала. Считать по соединениям точнее, чем по
// процессам: счётчик процесса уменьшается, когда его соединение закрылось,
// и в нём смешаны интернет и обмен внутри самого компьютера (lo0).
type sampler struct {
	ready   bool // первый замер уже был
	conns   map[string]*tracked
	tuples  map[string]time.Time // когда видели соединение, без привязки к PID
	short   []*store.Conn        // закрылись между замерами, видел только захват
	traffic map[trafficKey]*store.Traffic
	uploads map[uploadKey]*upload // то же в интернет, но по процессам
}

type tracked struct {
	rec                  *store.Conn
	localAddr, localPort string
	journal              bool // показывать в журнале (не слушающий сокет)
	rx, tx               uint64
	seen                 time.Time
	dirty                bool
}

type uploadKey struct {
	minute int64
	pid    int
	app    string
}

type trafficKey struct {
	minute int64
	app    string
}

// shortFlow это TCP-соединение целиком, как его увидел захват пакетов.
type shortFlow struct {
	Proto, LocalAddr, LocalPort, RemoteAddr, RemotePort string
	Interface, Site                                     string
	First, Last                                         time.Time
	Rx, Tx                                              uint64
}

const forgetConn = time.Minute

func newSampler() *sampler {
	return &sampler{conns: map[string]*tracked{}, tuples: map[string]time.Time{}, traffic: map[trafficKey]*store.Traffic{}, uploads: map[uploadKey]*upload{}}
}

func tupleKey(proto, la, lp, ra, rp string) string {
	return proto + "|" + stripZone(la) + "|" + lp + "|" + stripZone(ra) + "|" + rp
}

// add учитывает очередной замер.
func (s *sampler) add(now time.Time, conns []Connection) {
	// У процесса бывает несколько одинаковых сокетов (*:5353), складываем их.
	sum := map[string]*Connection{}
	for i := range conns {
		c := &conns[i]
		c.Scope = scopeOf(stripZone(c.RemoteAddr))
		if loopIface(c.Interface) || c.Scope == "local" {
			continue // обмен внутри компьютера
		}
		tuple := tupleKey(c.Proto, c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort)
		s.tuples[tuple] = now
		k := strconv.Itoa(c.PID) + "|" + tuple
		if p := sum[k]; p != nil {
			p.BytesIn += c.BytesIn
			p.BytesOut += c.BytesOut
		} else {
			sum[k] = c
		}
	}

	for k, c := range sum {
		t := s.conns[k]
		if t == nil {
			t = &tracked{localAddr: c.LocalAddr, localPort: c.LocalPort,
				journal: (c.Scope == "internet" || c.Scope == "lan") && c.PID != os.Getpid(),
				rec: &store.Conn{First: now, App: c.App, Process: c.Process, PID: c.PID, Proto: c.Proto,
					RemoteAddr: c.RemoteAddr, RemotePort: c.RemotePort, Interface: c.Interface}}
			if !s.ready {
				t.rx, t.tx = c.BytesIn, c.BytesOut // накопилось до запуска агента
			}
			t.dirty = true
			s.conns[k] = t
		}
		rx, tx := delta(c.BytesIn, t.rx), delta(c.BytesOut, t.tx)
		t.rx, t.tx, t.seen = c.BytesIn, c.BytesOut, now
		open := c.State != "TimeWait" && c.State != "Closed"
		if rx+tx > 0 || open != t.rec.Open {
			t.dirty = true
		}
		t.rec.Rx += rx
		t.rec.Tx += tx
		t.rec.Open, t.rec.Last = open, now
		if rx+tx > 0 {
			key := trafficKey{now.Truncate(time.Minute).Unix(), c.App}
			row := s.traffic[key]
			if row == nil {
				row = &store.Traffic{Minute: now.Truncate(time.Minute), App: c.App}
				s.traffic[key] = row
			}
			row.Rx += rx
			row.Tx += tx
			if c.Scope == "internet" {
				row.TxInet += tx
				s.upload(row.Minute, c, tx)
			}
		}
	}

	for _, t := range s.conns {
		if t.seen != now && t.rec.Open {
			t.rec.Open, t.dirty = false, true
		}
	}
	s.ready = true
}

func (s *sampler) upload(minute time.Time, c *Connection, tx uint64) {
	if tx == 0 {
		return
	}
	k := uploadKey{minute.Unix(), c.PID, c.App}
	if s.uploads[k] == nil {
		s.uploads[k] = &upload{app: c.App, pid: c.PID, path: c.path, own: sameAgent(c.PID), minute: minute}
	}
	s.uploads[k].bytes += tx
}

// takeUploads отдаёт накопленную отправку по процессам.
func (s *sampler) takeUploads() []upload {
	var res []upload
	for _, u := range s.uploads {
		res = append(res, *u)
	}
	clear(s.uploads)
	return res
}

// delta: прирост счётчика. Если он стал меньше, порт заняло новое соединение.
func delta(cur, prev uint64) uint64 {
	if cur < prev {
		return cur
	}
	return cur - prev
}

// addShort добавляет соединения, которые не попали ни в один замер.
func (s *sampler) addShort(flows []shortFlow) {
	for _, f := range flows {
		if _, ok := s.tuples[tupleKey(f.Proto, f.LocalAddr, f.LocalPort, f.RemoteAddr, f.RemotePort)]; ok {
			continue
		}
		if f.Site == "" && slices.Contains(onlineAddrs, net.JoinHostPort(f.RemoteAddr, f.RemotePort)) {
			continue // скорее всего, собственная проверка связи
		}
		if sc := scopeOf(f.RemoteAddr); sc != "internet" && sc != "lan" {
			continue
		}
		s.short = append(s.short, &store.Conn{First: f.First, Last: f.Last, Proto: f.Proto, RemoteAddr: f.RemoteAddr,
			RemotePort: f.RemotePort, Site: f.Site, Interface: f.Interface, Rx: f.Rx, Tx: f.Tx})
	}
}

// take отдаёт накопленное для записи в базу и забывает давно закрытое.
func (s *sampler) take(now time.Time) ([]store.Traffic, []*store.Conn) {
	var traffic []store.Traffic
	for _, r := range s.traffic {
		traffic = append(traffic, *r)
	}
	clear(s.traffic)

	conns := s.short
	s.short = nil
	for k, t := range s.conns {
		if t.journal {
			if t.rec.Site == "" {
				t.rec.Site, _ = siteName(t.rec.Proto, t.localAddr, t.localPort, t.rec.RemoteAddr, t.rec.RemotePort)
				t.dirty = t.dirty || t.rec.Site != ""
			}
			if t.dirty {
				conns = append(conns, t.rec)
			}
		}
		t.dirty = false
		if now.Sub(t.seen) > forgetConn {
			delete(s.conns, k)
		}
	}
	for k, at := range s.tuples {
		if now.Sub(at) > forgetConn {
			delete(s.tuples, k)
		}
	}
	return traffic, conns
}
