//go:build darwin

package collector

import (
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// fakeHandle ждёт пакетов, пока его не закроют, как pcap на тихой карте.
type fakeHandle struct {
	once   sync.Once
	closed chan struct{}
}

func (h *fakeHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	<-h.closed
	return nil, gopacket.CaptureInfo{}, io.EOF
}
func (h *fakeHandle) LinkType() layers.LinkType { return layers.LinkTypeEthernet }
func (h *fakeHandle) Close()                    { h.once.Do(func() { close(h.closed) }) }

// fakeNet это набор карт, который можно менять по ходу теста.
type fakeNet struct {
	names  []string
	opened map[string][]*fakeHandle
	err    error
}

func (n *fakeNet) capture() *capture {
	n.opened = map[string][]*fakeHandle{}
	return newCapture(
		func() ([]string, error) { return n.names, nil },
		func(name string) (packetHandle, error) {
			if n.err != nil {
				return nil, n.err
			}
			h := &fakeHandle{closed: make(chan struct{})}
			n.opened[name] = append(n.opened[name], h)
			return h, nil
		})
}

func waitNames(t *testing.T, c *capture, want ...string) {
	t.Helper()
	var got []string
	for range 200 {
		if got = c.names(); slices.Equal(got, want) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("захват идёт на %v, нужно %v", got, want)
}

func TestCapturePicksUpNewInterface(t *testing.T) {
	n := &fakeNet{names: []string{"en0"}}
	c := n.capture()
	c.refresh()
	waitNames(t, c, "en0")

	n.names = []string{"en0", "utun5"} // включили VPN
	c.refresh()
	waitNames(t, c, "en0", "utun5")
	if len(n.opened["en0"]) != 1 {
		t.Errorf("en0 открыт %d раз, нужен 1", len(n.opened["en0"]))
	}
}

func TestCaptureClosesVanishedInterface(t *testing.T) {
	n := &fakeNet{names: []string{"en0", "utun5"}}
	c := n.capture()
	c.refresh()
	n.names = []string{"en0"} // выключили VPN
	c.refresh()
	waitNames(t, c, "en0")
	select {
	case <-n.opened["utun5"][0].closed:
	case <-time.After(time.Second):
		t.Error("utun5 не закрыт")
	}
}

// VPN переподключился между проверками: имя то же, но старое чтение оборвалось.
func TestCaptureReopensBrokenInterface(t *testing.T) {
	n := &fakeNet{names: []string{"en0", "utun5"}}
	c := n.capture()
	c.refresh()
	n.opened["utun5"][0].Close()
	waitNames(t, c, "en0")
	c.refresh()
	waitNames(t, c, "en0", "utun5")
}

func TestCaptureReportsMissingPermission(t *testing.T) {
	n := &fakeNet{names: []string{"en0"}, err: errors.New("permission denied")}
	c := n.capture()
	c.refresh()
	if c.enabled || c.err != "permission denied" {
		t.Errorf("enabled=%v err=%q", c.enabled, c.err)
	}
}
