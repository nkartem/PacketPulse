//go:build darwin

package wire

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gopacket/gopacket/pcap"
)

// LiveSupported: на macOS живой захват есть (через libpcap, нужен sudo).
const LiveSupported = true

const (
	pcapIfUp       = 0x2 // PCAP_IF_UP
	pcapIfLoopback = 0x1 // PCAP_IF_LOOPBACK
	maxLiveIfaces  = 16
)

// Interfaces перечисляет карты, которые видит libpcap.
func Interfaces() ([]Iface, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	out := make([]Iface, 0, len(devs))
	for _, d := range devs {
		ifc := Iface{Name: d.Name, Desc: d.Description, Addrs: []string{}, Up: d.Flags&pcapIfUp != 0, Loopback: d.Flags&pcapIfLoopback != 0}
		for _, a := range d.Addresses {
			if a.IP != nil {
				ifc.Addrs = append(ifc.Addrs, a.IP.String())
			}
		}
		out = append(out, ifc)
	}
	return out, nil
}

// CheckBPF проверяет фильтр захвата: libpcap компилирует его без прав root.
func CheckBPF(expr string) error {
	if strings.TrimSpace(expr) == "" {
		return nil
	}
	if len(expr) > 2000 {
		return errors.New("фильтр захвата слишком длинный")
	}
	return compileBPF(expr)
}

type liveCap struct {
	once    sync.Once
	stop    chan struct{}
	wg      sync.WaitGroup
	handles []*pcap.Handle
}

func (l *liveCap) Stop() {
	l.once.Do(func() {
		close(l.stop)
		l.wg.Wait() // чтение кончается само за время ожидания pcap (100 мс)
		for _, h := range l.handles {
			h.Close()
		}
	})
}

func openLive(name string, o LiveOptions, pktap bool) (*pcap.Handle, error) {
	in, err := pcap.NewInactiveHandle(name)
	if err != nil {
		return nil, err
	}
	defer in.CleanUp()
	in.SetSnapLen(o.Snaplen)
	in.SetPromisc(o.Promisc)
	in.SetTimeout(100 * time.Millisecond)
	in.SetImmediateMode(true)
	in.SetBufferSize(8 << 20)
	if pktap {
		if err := in.SetWantPktap(true); err != nil {
			return nil, err
		}
	}
	h, err := in.Activate()
	if err != nil {
		return nil, err
	}
	if o.Filter != "" {
		if err := h.SetBPFFilter(o.Filter); err != nil {
			h.Close()
			return nil, fmt.Errorf("фильтр захвата: %w", err)
		}
	}
	return h, nil
}

// openIfaces проверяет настройки и открывает выбранные карты.
func openIfaces(o *LiveOptions) ([]*pcap.Handle, error) {
	if len(o.Ifaces) == 0 {
		return nil, errors.New("выберите хотя бы одну сетевую карту")
	}
	if len(o.Ifaces) > maxLiveIfaces {
		return nil, fmt.Errorf("не больше %d карт сразу", maxLiveIfaces)
	}
	if o.Snaplen <= 0 || o.Snaplen > MaxFrameSize {
		o.Snaplen = MaxFrameSize
	}
	if err := trimFilter(o); err != nil {
		return nil, err
	}
	var handles []*pcap.Handle
	for _, name := range o.Ifaces {
		h, err := openLive(name, *o, o.Pktap)
		if err != nil && o.Pktap {
			h, err = openLive(name, *o, false) // без PKTAP, но хоть что-то
		}
		if err != nil {
			for _, h := range handles {
				h.Close()
			}
			if os.Geteuid() != 0 {
				return nil, fmt.Errorf("не удалось открыть %s: %v. Для захвата запустите агента с правами администратора: make agent-sudo", name, err)
			}
			return nil, fmt.Errorf("не удалось открыть %s: %v", name, err)
		}
		handles = append(handles, h)
	}
	return handles, nil
}

// StartLive начинает новый живой захват: старые пакеты сессии удаляются.
func (s *Session) StartLive(o LiveOptions) error {
	handles, err := openIfaces(&o)
	if err != nil {
		return err
	}
	l := &liveCap{stop: make(chan struct{}), handles: handles}
	s.Reset("live", strings.Join(o.Ifaces, ", "), o.Filter)
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	if !s.setLive(gen, l) {
		l.Stop()
		return errors.New("захват перезапустили одновременно из двух окон, попробуйте ещё раз")
	}
	for i, h := range l.handles {
		l.wg.Add(1)
		go s.readLive(l, h, o.Ifaces[i])
	}
	return nil
}

func (s *Session) readLive(l *liveCap, h *pcap.Handle, iface string) {
	defer l.wg.Done()
	link := NormalizeLink(int(h.LinkType()))
	for {
		select {
		case <-l.stop:
			return
		default:
		}
		data, ci, err := h.ReadPacketData() // отдаёт копию байтов
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			continue
		}
		if err != nil {
			s.SetError(iface + ": " + err.Error())
			go func() { // Stop ждёт эту горутину, поэтому из другой
				l.Stop()
				s.liveDone(l)
			}()
			return
		}
		ts := ci.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		f := &Frame{Time: ts, Iface: iface, Link: link, OrigLen: ci.Length, Data: data}
		if err := s.Add(f); errors.Is(err, ErrFull) {
			s.SetError("память под пакеты заполнена, захват остановлен: сохраните пакеты в файл или очистите список")
			go func() {
				l.Stop()
				s.liveDone(l)
			}()
			return
		}
	}
}
