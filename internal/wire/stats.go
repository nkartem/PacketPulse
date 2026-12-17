package wire

import (
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"
)

const maxStatRows = 5000

// ProtoNode — строка иерархии протоколов.
type ProtoNode struct {
	Name    string       `json:"name"`
	Packets int          `json:"packets"`
	Bytes   int          `json:"bytes"`
	Kids    []*ProtoNode `json:"kids,omitempty"`
}

// Conv — разговор двух адресов (или адресов с портами).
type Conv struct {
	A       string  `json:"a"`
	B       string  `json:"b"`
	PktsAB  int     `json:"pktsAB"`
	BytesAB int     `json:"bytesAB"`
	PktsBA  int     `json:"pktsBA"`
	BytesBA int     `json:"bytesBA"`
	Start   float64 `json:"start"`
	Dur     float64 `json:"dur"`
	Stream  int     `json:"stream"`
	Filter  string  `json:"filter"`
}

// Endpoint — один участник обмена.
type Endpoint struct {
	Addr    string `json:"addr"`
	Packets int    `json:"packets"`
	Bytes   int    `json:"bytes"`
	TxPkts  int    `json:"txPkts"`
	TxBytes int    `json:"txBytes"`
	RxPkts  int    `json:"rxPkts"`
	RxBytes int    `json:"rxBytes"`
	Filter  string `json:"filter"`
}

// IOBucket — точка графика ввода-вывода.
type IOBucket struct {
	T       float64 `json:"t"`
	Packets int     `json:"packets"`
	Bytes   int     `json:"bytes"`
}

// Stats — ответ /api/wire/stats.
type Stats struct {
	Packets   int          `json:"packets"`
	Bytes     int          `json:"bytes"`
	Duration  float64      `json:"duration"`
	Pending   bool         `json:"pending"`
	Error     *FilterError `json:"filterError,omitempty"`
	Protocols *ProtoNode   `json:"protocols,omitempty"`
	Convs     []Conv       `json:"convs,omitempty"`
	Endpoints []Endpoint   `json:"endpoints,omitempty"`
	Interval  float64      `json:"interval,omitempty"`
	IO        []IOBucket   `json:"io,omitempty"`
}

// Stats считает статистику по пакетам, подходящим под фильтр.
// kind: protocols, conv-ip, conv-tcp, conv-udp, end-ip, end-tcp, end-udp, io.
func (s *Session) Stats(expr, kind string, interval float64) Stats {
	var out Stats
	idx, _, pending, err := s.Matched(expr)
	out.Pending = pending
	if err != nil {
		if fe, ok := err.(*FilterError); ok {
			out.Error = fe
		} else {
			out.Error = &FilterError{Msg: err.Error()}
		}
		return out
	}
	frames, _, first := s.snapshot()
	sel := make([]*Frame, 0, len(idx))
	for _, i := range idx {
		if int(i) < len(frames) {
			sel = append(sel, frames[i])
		}
	}
	out.Packets = len(sel)
	for _, f := range sel {
		out.Bytes += f.OrigLen
	}
	if len(sel) > 0 {
		out.Duration = sel[len(sel)-1].Time.Sub(sel[0].Time).Seconds()
	}
	switch {
	case kind == "protocols":
		out.Protocols = protoHierarchy(sel)
	case strings.HasPrefix(kind, "conv-"):
		out.Convs = conversations(sel, kind[5:], first)
	case strings.HasPrefix(kind, "end-"):
		out.Endpoints = endpoints(sel, kind[4:])
	case kind == "io":
		out.Interval, out.IO = ioGraph(sel, first, interval)
	}
	return out
}

func protoHierarchy(sel []*Frame) *ProtoNode {
	root := &ProtoNode{Name: "frame"}
	for _, f := range sel {
		root.Packets++
		root.Bytes += f.OrigLen
		n := root
		parts := strings.Split(f.path, ":")
		for _, p := range parts[min(1, len(parts)):] { // первый — сам кадр
			var kid *ProtoNode
			for _, k := range n.Kids {
				if k.Name == p {
					kid = k
					break
				}
			}
			if kid == nil {
				kid = &ProtoNode{Name: p}
				n.Kids = append(n.Kids, kid)
			}
			kid.Packets++
			kid.Bytes += f.OrigLen
			n = kid
		}
	}
	var sortKids func(*ProtoNode)
	sortKids = func(n *ProtoNode) {
		sort.Slice(n.Kids, func(i, j int) bool { return n.Kids[i].Bytes > n.Kids[j].Bytes })
		for _, k := range n.Kids {
			sortKids(k)
		}
	}
	sortKids(root)
	return root
}

func addrField(a netip.Addr) string {
	if a.Is4() {
		return "ip.addr"
	}
	return "ipv6.addr"
}

func conversations(sel []*Frame, layer string, first time.Time) []Conv {
	type key struct {
		a, b   netip.Addr
		ap, bp uint16
	}
	m := map[key]*Conv{}
	var order []key
	for _, f := range sel {
		n := f.net
		if !n.Src.IsValid() {
			continue
		}
		switch layer {
		case "tcp":
			if n.L4 != 6 {
				continue
			}
		case "udp":
			if n.L4 != 17 {
				continue
			}
		case "ip":
			n.SPort, n.DPort = 0, 0
		default:
			return nil
		}
		k := key{n.Src, n.Dst, n.SPort, n.DPort}
		rev := key{n.Dst, n.Src, n.DPort, n.SPort}
		c, fwd := m[k], true
		if c == nil {
			if c = m[rev]; c != nil {
				fwd = false
			}
		}
		t := f.Time.Sub(first).Seconds()
		if c == nil {
			if len(m) >= maxStatRows*4 {
				continue
			}
			c = &Conv{Start: t, Stream: -1}
			if layer == "ip" {
				c.A, c.B = n.Src.String(), n.Dst.String()
				c.Filter = addrField(n.Src) + " == " + c.A + " && " + addrField(n.Dst) + " == " + c.B
			} else {
				c.A, c.B = endpoint(n.Src, n.SPort), endpoint(n.Dst, n.DPort)
				c.Stream = int(f.stream)
				c.Filter = layer + ".stream == " + itoa(c.Stream)
			}
			m[k] = c
			order = append(order, k)
		}
		if fwd {
			c.PktsAB++
			c.BytesAB += f.OrigLen
		} else {
			c.PktsBA++
			c.BytesBA += f.OrigLen
		}
		c.Dur = t - c.Start
	}
	out := make([]Conv, 0, len(m))
	for _, k := range order {
		out = append(out, *m[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].BytesAB+out[i].BytesBA > out[j].BytesAB+out[j].BytesBA })
	if len(out) > maxStatRows {
		out = out[:maxStatRows]
	}
	return out
}

func endpoints(sel []*Frame, layer string) []Endpoint {
	type key struct {
		a netip.Addr
		p uint16
	}
	m := map[key]*Endpoint{}
	get := func(a netip.Addr, p uint16) *Endpoint {
		k := key{a, p}
		e := m[k]
		if e == nil && len(m) < maxStatRows*4 {
			e = &Endpoint{}
			if layer == "ip" {
				e.Addr = a.String()
				e.Filter = addrField(a) + " == " + e.Addr
			} else {
				e.Addr = endpoint(a, p)
				e.Filter = addrField(a) + " == " + a.String() + " && " + layer + ".port == " + itoa(int(p))
			}
			m[k] = e
		}
		return e
	}
	for _, f := range sel {
		n := f.net
		if !n.Src.IsValid() {
			continue
		}
		switch layer {
		case "tcp":
			if n.L4 != 6 {
				continue
			}
		case "udp":
			if n.L4 != 17 {
				continue
			}
		case "ip":
			n.SPort, n.DPort = 0, 0
		default:
			return nil
		}
		if e := get(n.Src, n.SPort); e != nil {
			e.Packets++
			e.Bytes += f.OrigLen
			e.TxPkts++
			e.TxBytes += f.OrigLen
		}
		if e := get(n.Dst, n.DPort); e != nil {
			e.Packets++
			e.Bytes += f.OrigLen
			e.RxPkts++
			e.RxBytes += f.OrigLen
		}
	}
	out := make([]Endpoint, 0, len(m))
	for _, e := range m {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bytes != out[j].Bytes {
			return out[i].Bytes > out[j].Bytes
		}
		return out[i].Addr < out[j].Addr
	})
	if len(out) > maxStatRows {
		out = out[:maxStatRows]
	}
	return out
}

var niceIntervals = []float64{0.001, 0.01, 0.1, 0.5, 1, 5, 10, 30, 60, 300, 600, 3600}

// ioGraph делит время на отрезки. interval <= 0 — подобрать самому, чтобы
// вышло не больше 300 точек.
func ioGraph(sel []*Frame, first time.Time, interval float64) (float64, []IOBucket) {
	if len(sel) == 0 {
		return max(interval, 1), nil
	}
	start := sel[0].Time.Sub(first).Seconds()
	end := sel[len(sel)-1].Time.Sub(first).Seconds()
	span := math.Max(end-start, 0.001)
	if interval <= 0 || math.IsNaN(interval) || span/interval > 2000 {
		interval = niceIntervals[len(niceIntervals)-1]
		for _, v := range niceIntervals {
			if span/v <= 300 {
				interval = v
				break
			}
		}
	}
	base := math.Floor(start/interval) * interval
	n := min(int((end-base)/interval)+1, 2001)
	out := make([]IOBucket, n)
	for i := range out {
		out[i].T = base + float64(i)*interval
	}
	for _, f := range sel {
		i := int((f.Time.Sub(first).Seconds() - base) / interval)
		if i >= 0 && i < n {
			out[i].Packets++
			out[i].Bytes += f.OrigLen
		}
	}
	return interval, out
}

// Export отдаёт кадры, подходящие под фильтр, для сохранения в файл.
func (s *Session) Export(expr string) ([]*Frame, error) {
	// дождаться, пока фильтр пройдёт всю сессию
	for i := 0; ; i++ {
		_, _, pending, err := s.Matched(expr)
		if err != nil {
			return nil, err
		}
		if !pending || i > 100 {
			break
		}
	}
	idx, _, _, _ := s.Matched(expr)
	frames, _, _ := s.snapshot()
	out := make([]*Frame, 0, len(idx))
	for _, i := range idx {
		if int(i) < len(frames) {
			out = append(out, frames[i])
		}
	}
	return out, nil
}
