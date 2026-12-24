//go:build darwin

package collector

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func exportQuery(rport string) *PacketQuery {
	return &PacketQuery{Proto: "tcp4", LocalAddr: myIP, LocalPort: "50000", RemoteAddr: "1.2.3.4", RemotePort: rport}
}

func TestExportConnectionAsPcap(t *testing.T) {
	c := testCapture()
	payload := bytes.Repeat([]byte("x"), 1000) // больше, чем показывает страница
	c.handle("en0", segment(t, 1, false, payload))
	c.handle("en0", buildTCP(t, "1.2.3.4", myIP, 443, 50000, false, true, nil))
	c.handle("en0", buildTCP(t, myIP, "9.9.9.9", 50000, 443, true, false, nil)) // чужое соединение

	var buf bytes.Buffer
	if err := c.export(&buf, exportQuery("443")); err != nil {
		t.Fatal(err)
	}
	r, err := pcapgo.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if r.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("тип %v", r.LinkType())
	}
	first, _, err := r.ReadPacketData()
	if err != nil || !bytes.Contains(first, payload) {
		t.Errorf("пакет должен быть целым: %d байт, %v", len(first), err)
	}
	if _, _, err := r.ReadPacketData(); err != nil {
		t.Errorf("ответ сервера: %v", err)
	}
	if _, _, err := r.ReadPacketData(); err == nil {
		t.Error("в файл попало чужое соединение")
	}
	if err := c.export(&buf, exportQuery("80")); !errors.Is(err, ErrNoPackets) {
		t.Errorf("нет пакетов: %v", err)
	}
}

// Общий файл содержит все карты, у каждой свой тип кадра.
func TestExportAllAsPcapng(t *testing.T) {
	c := testCapture()
	c.links["utun4"] = layers.LinkTypeNull
	c.handle("en0", segment(t, 1, false, nil))
	c.handle("utun4", segment(t, 2, false, nil))
	var buf bytes.Buffer
	if err := c.export(&buf, nil); err != nil {
		t.Fatal(err)
	}
	r, err := pcapgo.NewNgReader(&buf, pcapgo.NgReaderOptions{WantMixedLinkType: true})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]layers.LinkType{}
	for {
		_, ci, err := r.ReadPacketData()
		if err != nil {
			break
		}
		i, _ := r.Interface(ci.InterfaceIndex)
		got[i.Name] = i.LinkType
	}
	if len(got) != 2 || got["en0"] != layers.LinkTypeEthernet || got["utun4"] != layers.LinkTypeNull {
		t.Errorf("%v", got)
	}
}

func TestRawPacketsAreBounded(t *testing.T) {
	r := rawRing{limit: 10_000}
	for i := range 100 {
		r.add(rawPacket{data: make([]byte, 1000), iface: string(rune('a' + i%26))})
	}
	if r.size > r.limit || len(r.pkts) == 0 || len(r.pkts) > 10 {
		t.Errorf("%d пакетов, %d байт", len(r.pkts), r.size)
	}
}

func TestPingLocalhost(t *testing.T) {
	rtt, ok, err := ping(context.Background(), "127.0.0.1", 5*time.Second)
	if err != nil || !ok || rtt <= 0 {
		t.Errorf("%v %v %v", rtt, ok, err)
	}
}
