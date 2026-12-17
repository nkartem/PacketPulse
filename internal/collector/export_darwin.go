//go:build darwin

package collector

import (
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/nkartem/PacketPulse/internal/wire"
)

// Сырые пакеты для файла .pcap. Лежат только в памяти, старые вытесняются.

const (
	rawLimit   = 32 << 20
	rawLoLimit = 8 << 20 // обмен внутри Mac храним отдельно, чтобы он не вытеснял остальное
	rawCost    = 200     // сколько примерно занимает запись без самих байтов
)

type rawPacket struct {
	iface string
	link  layers.LinkType
	key   flowKey // local это отправитель; пусто, если не TCP и не UDP
	ci    gopacket.CaptureInfo
	data  []byte
}

type rawRing struct {
	limit, size int
	pkts        []rawPacket
}

func (r *rawRing) add(p rawPacket) {
	r.pkts = append(r.pkts, p)
	r.size += len(p.data) + rawCost
	for r.size > r.limit {
		r.size -= len(r.pkts[0].data) + rawCost
		r.pkts[0] = rawPacket{} // отпускаем байты, не дожидаясь переноса массива
		r.pkts = r.pkts[1:]
	}
}

// keep запоминает пакет как есть. Вызывать под c.mu.
func (c *capture) keep(iface string, key flowKey, pkt gopacket.Packet) {
	ci, data := pkt.Metadata().CaptureInfo, pkt.Data()
	ci.CaptureLength, ci.Length = len(data), max(ci.Length, len(data))
	if ci.Timestamp.IsZero() {
		ci.Timestamp = time.Now()
	}
	ring := &c.raw
	if strings.HasPrefix(iface, "lo") {
		ring = &c.rawLo
	}
	ring.add(rawPacket{iface: iface, link: c.links[iface], key: key, ci: ci, data: data})
}

// matcher возвращает условие «пакет относится к соединению q».
func (c *capture) matcher(q PacketQuery) func(flowKey) bool {
	proto := strings.TrimRight(q.Proto, "46")
	la, err1 := netip.ParseAddr(stripZone(q.LocalAddr))
	ra, err2 := netip.ParseAddr(stripZone(q.RemoteAddr))
	lp, _ := strconv.Atoi(q.LocalPort)
	rp, _ := strconv.Atoi(q.RemotePort)
	if err1 != nil {
		return func(flowKey) bool { return false }
	}
	if err2 == nil {
		out := flowKey{proto, la, ra, uint16(lp), uint16(rp)}
		in := flowKey{proto, ra, la, uint16(rp), uint16(lp)}
		return func(k flowKey) bool { return k == out || k == in }
	}
	// Удалённый адрес "*": все пакеты на этот локальный порт и с него.
	local := c.localAddrs()
	mine := func(a netip.Addr, port uint16) bool {
		return port == uint16(lp) && (a == la || la.IsUnspecified() && local[a])
	}
	return func(k flowKey) bool {
		return k.proto == proto && (mine(k.local, k.lport) || mine(k.rmt, k.rport))
	}
}

// export пишет пакеты соединения q, а без q все, что есть в памяти. Если у
// всех пакетов один тип кадра, получается обычный pcap, иначе pcapng:
// классический формат не умеет смешивать Wi-Fi и VPN в одном файле.
func (c *capture) export(w io.Writer, q *PacketQuery) error {
	c.mu.Lock()
	match := func(flowKey) bool { return true }
	if q != nil {
		match = c.matcher(*q)
	}
	var pkts []rawPacket
	for _, r := range []*rawRing{&c.raw, &c.rawLo} {
		for _, p := range r.pkts {
			if match(p.key) {
				pkts = append(pkts, p)
			}
		}
	}
	c.mu.Unlock()
	if len(pkts) == 0 {
		return ErrNoPackets
	}
	slices.SortStableFunc(pkts, func(a, b rawPacket) int { return a.ci.Timestamp.Compare(b.ci.Timestamp) })

	if q != nil && !slices.ContainsFunc(pkts, func(p rawPacket) bool { return p.link != pkts[0].link }) {
		pw := pcapgo.NewWriter(w)
		if err := pw.WriteFileHeader(capSnaplen, pkts[0].link); err != nil {
			return err
		}
		for _, p := range pkts {
			if err := pw.WritePacket(p.ci, p.data); err != nil {
				return err
			}
		}
		return nil
	}

	type card struct {
		name string
		link layers.LinkType
	}
	ids := map[card]int{}
	var nw *pcapgo.NgWriter
	for _, p := range pkts {
		k := card{p.iface, p.link}
		id, ok := ids[k]
		if !ok {
			desc := pcapgo.NgInterface{Name: p.iface, LinkType: p.link, SnapLength: capSnaplen}
			var err error
			if nw == nil {
				nw, err = pcapgo.NewNgWriterInterface(w, desc, pcapgo.DefaultNgWriterOptions)
			} else {
				id, err = nw.AddInterface(desc)
			}
			if err != nil {
				return err
			}
			ids[k] = id
		}
		p.ci.InterfaceIndex = id
		if err := nw.WritePacket(p.ci, p.data); err != nil {
			return err
		}
	}
	return nw.Flush()
}

// ExportPackets пишет перехваченные пакеты в формате pcap или pcapng.
// q = nil: пакеты всех программ.
func ExportPackets(w io.Writer, q *PacketQuery) error {
	if !captureEnabled() {
		return ErrNoCapture
	}
	return cap0.export(w, q)
}

// RawFrames отдаёт копию пакетов, которые агент уже держит в памяти, для
// вкладки «Пакеты». Байты общие: кольцо их не меняет, а только забывает.
func RawFrames() ([]*wire.Frame, error) {
	if !captureEnabled() {
		return nil, ErrNoCapture
	}
	c := cap0
	c.mu.Lock()
	var out []*wire.Frame
	for _, r := range []*rawRing{&c.raw, &c.rawLo} {
		for _, p := range r.pkts {
			out = append(out, &wire.Frame{Time: p.ci.Timestamp, Iface: p.iface, Link: wire.NormalizeLink(int(p.link)), OrigLen: p.ci.Length, Data: p.data})
		}
	}
	c.mu.Unlock()
	if len(out) == 0 {
		return nil, ErrNoPackets
	}
	slices.SortStableFunc(out, func(a, b *wire.Frame) int { return a.Time.Compare(b.Time) })
	return out, nil
}
