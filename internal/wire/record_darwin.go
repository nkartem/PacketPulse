package wire

import (
	"errors"
	"sync"
	"time"

	"github.com/gopacket/gopacket/pcap"
)

type diskCap struct {
	liveCap
	mu     sync.Mutex
	closed bool
}

func (d *diskCap) Stop() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	d.liveCap.Stop()
}

// Dropped: сколько пакетов система не успела отдать.
func (d *diskCap) Dropped() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	if d.closed {
		return 0
	}
	for _, h := range d.handles {
		if st, err := h.Stats(); err == nil {
			n += st.PacketsDropped
		}
	}
	return n
}

// openRecord слушает карты отдельно от вкладки «Пакеты»: запись и живой захват
// могут идти одновременно.
func openRecord(o LiveOptions, add func(*Frame) error, fail func(error)) (recSource, error) {
	hs, err := openIfaces(&o)
	if err != nil {
		return nil, err
	}
	d := &diskCap{liveCap: liveCap{stop: make(chan struct{}), handles: hs}}
	for i, h := range hs {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			readFrames(d.stop, h, o.Ifaces[i], add, fail)
		}()
	}
	return d, nil
}

// readFrames читает пакеты, пока не закроют stop или add не вернёт ошибку.
func readFrames(stop chan struct{}, h *pcap.Handle, iface string, add func(*Frame) error, fail func(error)) {
	link := NormalizeLink(int(h.LinkType()))
	for {
		select {
		case <-stop:
			return
		default:
		}
		data, ci, err := h.ReadPacketData()
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			continue
		}
		if err != nil {
			fail(errors.New(iface + ": " + err.Error()))
			return
		}
		ts := ci.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		if add(&Frame{Time: ts, Iface: iface, Link: link, OrigLen: ci.Length, Data: data}) != nil {
			return
		}
	}
}
