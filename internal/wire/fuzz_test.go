package wire

import (
	"bytes"
	"os"
	"regexp"
	"testing"
)

// Fuzz-тесты: разборщик, файлы и фильтры не должны падать, зависать или
// показывать байты за пределами кадра, какие бы данные им ни дали.
// Запуск: go test -fuzz=FuzzDissect ./internal/wire

func FuzzDissect(f *testing.F) {
	for _, p := range [][]byte{
		tcpPkt(f, 50000, 443, 101, false, true, clientHello("example.org")),
		dnsPkt(f, true),
		udpPkt(f, 68, 67, make([]byte, 300)),
		tcpPkt(f, 50001, 80, 1, false, true, []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")),
		udpPkt(f, 50003, 443, []byte{0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0}),
	} {
		f.Add(uint8(LinkEthernet), p)
	}
	f.Add(uint8(LinkNull), []byte{2, 0, 0, 0, 0x45, 0, 0, 20})
	f.Fuzz(func(t *testing.T, link uint8, data []byte) {
		links := []int{LinkEthernet, LinkNull, LinkRaw, LinkLoop, LinkLinuxSLL, LinkPktap, LinkIPv4, int(link)}
		fr := &Frame{No: 1, Link: links[int(link)%len(links)], Data: data, OrigLen: len(data)}
		r := Dissect(fr, Ctx{Stream: 1}, true, map[string]bool{"*": true})
		var walk func([]*Node)
		walk = func(ns []*Node) {
			for _, n := range ns {
				if n.Off < 0 || n.Len < 0 || n.Off+n.Len > len(data) && !n.Warn {
					t.Fatalf("поле %q указывает за пределы кадра: %d+%d из %d", n.Label, n.Off, n.Len, len(data))
				}
				walk(n.Kids)
			}
		}
		walk(r.Tree)
	})
}

func FuzzReadCapture(f *testing.F) {
	var buf bytes.Buffer
	WritePcapng(&buf, []*Frame{frame(1, dnsPkt(f, false)), frame(2, dnsPkt(f, true))})
	f.Add(buf.Bytes())
	f.Add([]byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		n := 0
		ReadCapture(bytes.NewReader(data), func(fr *Frame) error {
			if len(fr.Data) > MaxFrameSize {
				t.Fatalf("кадр %d байт", len(fr.Data))
			}
			if n++; n > len(data) {
				t.Fatal("кадров больше, чем байтов в файле")
			}
			Dissect(fr, Ctx{Stream: -1}, true, nil)
			return nil
		})
	})
}

func FuzzFilter(f *testing.F) {
	for _, s := range []string{"ip.addr == 192.0.2.1 && tcp.port in {80 443}", `http.host matches "(?i)x"`, "!(dns || arp)", "frame contains 16:03"} {
		f.Add(s)
	}
	pkt := frame(1, tcpPkt(f, 50001, 80, 1, false, true, []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")))
	f.Fuzz(func(t *testing.T, s string) {
		flt, err := ParseFilter(s)
		if err != nil || flt == nil {
			return
		}
		flt.Match(pkt, Dissect(pkt, Ctx{Stream: 0}, false, flt.Want()))
	})
}

// Каждое поле, которое выдаёт разборщик, должно быть известно фильтру.
func TestFieldsKnown(t *testing.T) {
	re := regexp.MustCompile(`(?:d\.add\([^,]+,\s*(?:"(?:[^"\\]|\\.)*"|[\w.]+),\s*|d\.set\(|d\.proto\(|field:\s*|"tcp\.flags\.\w+"|f\s*:=\s*map\[uint8\]string\{)"([a-z_0-9]+(?:\.[a-z_0-9]+)*)"`)
	any := regexp.MustCompile(`"((?:frame|eth|vlan|null|sll|pktap|arp|ip|ipv6|icmp|icmpv6|igmp|esp|tcp|udp|dns|mdns|llmnr|http|ssdp|tls|dhcp|ntp|quic|data|_ws)\.[a-z_0-9.]+)"`)
	for _, file := range []string{"dissect.go", "dissect_l4.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range append(re.FindAllStringSubmatch(string(src), -1), any.FindAllStringSubmatch(string(src), -1)...) {
			if _, ok := FieldInfo[m[1]]; !ok {
				t.Errorf("%s: поля %q нет в FieldInfo", file, m[1])
			}
		}
	}
}
