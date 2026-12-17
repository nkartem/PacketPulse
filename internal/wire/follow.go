package wire

import (
	"fmt"
	"net/netip"
	"strconv"
)

const maxFollowBytes = 8 << 20

// Chunk это кусок разговора в одну сторону. Dir 0 — от того, кто начал.
type Chunk struct {
	Dir  int    `json:"d"`
	No   int    `json:"no"`
	Data []byte `json:"b,omitempty"`
	Gap  int    `json:"gap,omitempty"` // столько байт не попало в захват
}

// Stream — «Follow TCP/UDP stream».
type Stream struct {
	L4        string  `json:"l4"`
	Index     int     `json:"index"`
	Filter    string  `json:"filter"`
	Client    string  `json:"client"`
	Server    string  `json:"server"`
	Chunks    []Chunk `json:"chunks"`
	Bytes     [2]int  `json:"bytes"`
	Packets   int     `json:"packets"`
	Truncated bool    `json:"truncated,omitempty"`
}

func endpoint(a netip.Addr, p uint16) string {
	return netip.AddrPortFrom(a, p).String()
}

// Follow собирает данные потока, к которому относится пакет no.
func (s *Session) Follow(no int) (*Stream, error) {
	f, first, err := s.frame(no)
	if err != nil {
		return nil, err
	}
	if f.stream < 0 {
		return nil, fmt.Errorf("пакет %d не относится к TCP- или UDP-потоку", no)
	}
	l4 := f.net.L4
	out := &Stream{L4: map[uint8]string{6: "tcp", 17: "udp"}[l4], Index: int(f.stream), Chunks: []Chunk{}}
	out.Filter = out.L4 + ".stream == " + strconv.Itoa(out.Index)
	frames, _, _ := s.snapshot()

	var client NetKey
	started := false
	type dirState struct {
		base, next uint32
		init       bool
	}
	var st [2]dirState
	total := 0
	emit := func(dir, no int, b []byte, gap int) {
		if total+len(b) > maxFollowBytes {
			out.Truncated = true
			b = b[:max(maxFollowBytes-total, 0)]
		}
		total += len(b)
		out.Bytes[dir] += len(b)
		if n := len(out.Chunks); n > 0 && gap == 0 && out.Chunks[n-1].Dir == dir && out.Chunks[n-1].Gap == 0 {
			out.Chunks[n-1].Data = append(out.Chunks[n-1].Data, b...)
			return
		}
		out.Chunks = append(out.Chunks, Chunk{Dir: dir, No: no, Data: append([]byte(nil), b...), Gap: gap})
	}
	for _, fr := range frames {
		if fr.stream != f.stream || fr.net.L4 != l4 || out.Truncated {
			continue
		}
		if !started {
			client, started = fr.net, true
			out.Client, out.Server = endpoint(client.Src, client.SPort), endpoint(client.Dst, client.DPort)
		}
		dir := 1
		if fr.net.Src == client.Src && fr.net.SPort == client.SPort {
			dir = 0
		}
		out.Packets++
		r := Dissect(fr, s.ctx(fr, first), false, nil)
		if l4 == 17 {
			if off, n := r.UDPPay[0], r.UDPPay[1]; n > 0 && off+n <= len(fr.Data) {
				emit(dir, fr.No, fr.Data[off:off+n], 0)
			}
			continue
		}
		t := r.TCP
		if !t.OK {
			continue
		}
		ds := &st[dir]
		if !ds.init {
			ds.base, ds.init = t.Seq, true
			if t.SYN {
				ds.base++
			}
		}
		if t.PayLen <= 0 || t.PayOff+t.PayLen > len(fr.Data) {
			continue
		}
		pay := fr.Data[t.PayOff : t.PayOff+t.PayLen]
		rel := t.Seq - ds.base
		end := rel + uint32(len(pay))
		if int32(end-ds.next) <= 0 {
			continue // повтор того, что уже было
		}
		// end > next, поэтому -d всегда меньше длины данных
		if d := int32(rel - ds.next); d < 0 {
			pay = pay[-d:] // начало уже было
		} else if d > 0 {
			emit(dir, fr.No, nil, int(d))
		}
		emit(dir, fr.No, pay, 0)
		ds.next = end
	}
	return out, nil
}
