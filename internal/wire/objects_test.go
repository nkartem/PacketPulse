package wire

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// talk строит пакеты соединения между клиентом A и сервером B.
type talk struct {
	t       testing.TB
	cp, sp  uint16
	seq     [2]uint32
	segment int
	pkts    [][]byte
}

func newTalk(t testing.TB, cp, sp uint16) *talk {
	c := &talk{t: t, cp: cp, sp: sp, seq: [2]uint32{1000, 0xfffffff0}, segment: 700} // номера сервера проходят через ноль
	c.pkt(0, true, false, nil)
	c.pkt(1, true, false, nil)
	c.seq[0]++
	c.seq[1]++
	return c
}

func (c *talk) pkt(dir int, syn, fin bool, b []byte) {
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: ipA, DstIP: ipB}
	tc := &layers.TCP{SrcPort: layers.TCPPort(c.cp), DstPort: layers.TCPPort(c.sp), Seq: c.seq[dir], SYN: syn, FIN: fin, ACK: !syn || dir == 1, Window: 65535}
	if dir == 1 {
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
		tc.SrcPort, tc.DstPort = tc.DstPort, tc.SrcPort
	}
	tc.SetNetworkLayerForChecksum(ip)
	c.pkts = append(c.pkts, build(c.t, eth(layers.EthernetTypeIPv4), ip, tc, gopacket.Payload(b)))
}

func (c *talk) send(dir int, s string) *talk {
	for b := []byte(s); len(b) > 0; {
		n := min(len(b), c.segment)
		c.pkt(dir, false, false, b[:n])
		c.seq[dir] += uint32(n)
		b = b[n:]
	}
	return c
}

func (c *talk) fin(dir int) *talk { c.pkt(dir, false, true, nil); return c }

func sessionOf(t testing.TB, groups ...[][]byte) *Session {
	s := NewSession()
	for _, g := range groups {
		for _, p := range g {
			if err := s.Add(frame(0, p)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return s
}

type gotFile struct {
	Object
	body string
}

func filesOf(t testing.TB, s *Session, expr string) []gotFile {
	t.Helper()
	list, err := s.ObjectList(t.Context(), expr)
	if err != nil {
		t.Fatal(err)
	}
	var res []gotFile
	for _, o := range list.Objects {
		one, body, err := s.Object(t.Context(), o.ID)
		if err != nil || one != o || len(body) != o.Size {
			t.Fatalf("%+v: %+v %v", o, one, err)
		}
		res = append(res, gotFile{o, string(body)})
	}
	return res
}

func gz(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

func reply(headers, body string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\n\r\n%s", headers, len(body), body)
}

func get(path string) string { return "GET " + path + " HTTP/1.1\r\nHost: files.example\r\n\r\n" }

func randomText(n int) string {
	r := rand.New(rand.NewSource(1))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Intn(256))
	}
	return string(b)
}

func TestObjectsHTTP(t *testing.T) {
	big := randomText(50_000)
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write([]byte("deflated"))
	zw.Close()
	c := newTalk(t, 50000, 8000)
	c.send(0, get("/a/photo.jpg?x=1")).send(1, reply("Content-Type: image/jpeg\r\n", big))
	c.send(0, "HEAD /skip HTTP/1.1\r\nHost: files.example\r\n\r\n").send(1, "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
	c.send(0, get("/page")).send(1, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\n")
	c.send(0, get("/")).send(1, reply("Content-Encoding: gzip\r\nContent-Type: text/css\r\n", gz("packed")))
	c.send(0, get("/d")).send(1, reply("Content-Encoding: deflate\r\n", z.String()))
	c.send(0, get("/b")).send(1, reply("Content-Encoding: br\r\nContent-Disposition: attachment; filename=\"../../re\u202eport.txt\"\r\n", "raw"))
	c.send(0, get("/gone")).send(1, "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n")
	c.send(0, get("/x1")+get("/x2")).send(1, reply("", "one")+reply("", "two")) // запросы подряд
	c.send(0, get("/tail.bin")).send(1, "HTTP/1.1 206 Partial Content\r\n\r\nuntil close").fin(1)

	for name, mix := range map[string]func([][]byte) [][]byte{
		"по порядку": func(p [][]byte) [][]byte { return p },
		"с повторами и перестановкой": func(p [][]byte) [][]byte {
			var out [][]byte
			for i := 0; i < len(p); i++ {
				// меняем местами соседние куски большого файла
				if i > 5 && i < 60 && i%2 == 0 {
					out = append(out, p[i+1], p[i], p[i+1])
					i++
					continue
				}
				out = append(out, p[i])
			}
			return out
		},
	} {
		got := filesOf(t, sessionOf(t, mix(c.pkts)), "")
		want := []string{"photo.jpg", "page.html", "index.css", "d", "report.txt", "x1", "x2", "tail.bin"}
		bodies := []string{big, "hello world", "packed", "deflated", "raw", "one", "two", "until close"}
		if len(got) != len(want) {
			t.Fatalf("%s: файлов %d: %+v", name, len(got), got)
		}
		for i, g := range got {
			if g.Name != want[i] || g.body != bodies[i] || g.Host != "files.example" || g.Lost != 0 || g.Open || g.Upload {
				t.Errorf("%s: %+v, нужно %s", name, g.Object, want[i])
			}
		}
		if got[0].URL != "http://files.example/a/photo.jpg?x=1" || got[0].Type != "image/jpeg" || got[4].Encoding != "br" || !got[7].Partial {
			t.Errorf("%+v", got)
		}
	}
}

func TestObjectsUpload(t *testing.T) {
	form := "--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"cat.png\"\r\nContent-Type: image/png\r\n\r\nPNG1\r\n--B\r\nContent-Disposition: form-data; name=\"g\"; filename=\"dog.png\"\r\n\r\nPNG2\r\n--B--\r\n"
	c := newTalk(t, 50001, 80)
	c.send(0, fmt.Sprintf("POST /up HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: %d\r\n\r\n%s", len(form), form)).send(1, reply("", "ok"))
	c.send(0, "PUT /raw.txt HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n").send(1, "HTTP/1.1 100 Continue\r\n\r\n").send(0, "data").send(1, reply("", "done"))
	got := filesOf(t, sessionOf(t, c.pkts), "")
	s := ""
	for _, g := range got {
		s += fmt.Sprintf("%s %v %s;", g.Name, g.Upload, g.body)
	}
	if s != "cat.png true PNG1;dog.png true PNG2;up false ok;raw.txt true data;raw.txt false done;" {
		t.Error(s)
	}
}

func TestObjectsWithLostPackets(t *testing.T) {
	big := randomText(7000)
	c := newTalk(t, 50002, 80)
	c.send(0, get("/one.bin")).send(1, reply("", big)).send(0, get("/two.bin")).send(1, reply("", "second"))
	c.send(0, get("/three.bin")).send(1, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
	pkts := append([][]byte(nil), c.pkts[:6]...)
	pkts = append(pkts, c.pkts[7:]...) // одного пакета из середины файла нет
	got := filesOf(t, sessionOf(t, pkts), "")
	if len(got) != 3 || got[0].Lost != 700 || got[0].Size != 6300 || got[1].body != "second" || got[1].Lost != 0 || !got[2].Open || got[2].Lost != 96 {
		t.Fatalf("%+v", got)
	}
	// Начало соединения не попало в захват.
	got = filesOf(t, sessionOf(t, c.pkts[8:]), "")
	if len(got) != 2 || got[0].Name != "two.bin" || got[0].body != "second" {
		t.Errorf("%+v", got)
	}
}

func TestObjectsFilterAndNewSession(t *testing.T) {
	a, b := newTalk(t, 50003, 80), newTalk(t, 50004, 80)
	a.send(0, get("/a.txt")).send(1, reply("", "A"))
	b.send(0, get("/b.txt")).send(1, reply("", "B"))
	again := newTalk(t, 50003, 80) // те же порты, новое соединение
	again.seq = [2]uint32{777_000, 888_000}
	again.pkts = nil
	again.pkt(0, true, false, nil)
	again.pkt(1, true, false, nil)
	again.seq[0]++
	again.seq[1]++
	again.send(0, get("/c.txt")).send(1, reply("", "C"))
	s := sessionOf(t, a.pkts, b.pkts, again.pkts)
	if got := filesOf(t, s, ""); len(got) != 3 || got[2].body != "C" {
		t.Errorf("%+v", got)
	}
	got := filesOf(t, s, `http.request.uri contains "b.txt"`)
	if len(got) != 1 || got[0].body != "B" {
		t.Errorf("%+v", got)
	}
	if _, err := s.ObjectList(t.Context(), "tcp ==="); err == nil {
		t.Error("ошибка фильтра потерялась")
	}
	s.Reset("", "", "")
	for _, id := range []string{got[0].ID, "", "x", "1-2", "0-0-0-0"} {
		if _, _, err := s.Object(t.Context(), id); err != ErrNoObject {
			t.Errorf("%q: %v", id, err)
		}
	}
}

func TestObjectsFTP(t *testing.T) {
	ctl := newTalk(t, 50010, 21)
	ctl.send(1, "220 hi\r\n").send(0, "PASV\r\n").send(1, "227 Entering Passive Mode (10,0,0,1,156,64)\r\n")
	data := newTalk(t, 50011, 40000)
	ctl2 := len(ctl.pkts)
	ctl.send(0, "RETR dir/readme.txt\r\n").send(0, "EPSV\r\n").send(1, "229 ok (|||40001|)\r\n").send(0, "STOR up.bin\r\n")
	data.send(1, "from server").fin(1)
	up := newTalk(t, 50012, 40001)
	up.send(0, "to server").fin(0)
	s := sessionOf(t, ctl.pkts[:ctl2], data.pkts, ctl.pkts[ctl2:], up.pkts)
	got := filesOf(t, s, "")
	if len(got) != 2 || got[0].Name != "readme.txt" || got[0].body != "from server" || got[0].Upload || got[1].Name != "up.bin" || got[1].body != "to server" || !got[1].Upload || got[1].Open {
		t.Fatalf("%+v", got)
	}
	if got := filesOf(t, s, "tcp.port == 21"); len(got) != 2 {
		t.Errorf("фильтр по управляющему соединению: %d", len(got))
	}
}

func TestUnpackBomb(t *testing.T) {
	x := &extractor{budget: 1000}
	bomb := []byte(gz(strings.Repeat("0", 100_000)))
	if out, left := x.unpack(bomb, "gzip"); left != "gzip" || len(out) != len(bomb) {
		t.Errorf("распаковали %d", len(out))
	}
	if x.budget > 0 {
		t.Error("распаковка не учтена")
	}
	if _, left := x.unpack([]byte(gz("ok")), "gzip"); left != "gzip" {
		t.Error("предел исчерпан, а файл распакован")
	}
}

func TestCleanFileName(t *testing.T) {
	for in, want := range map[string]string{
		"../../etc/passwd": "passwd", `C:\x\a.exe`: "a.exe", "..": "", ".bashrc": "bashrc", "a\x00b\n.txt": "ab.txt",
		"инв\u202efdp.exe": "инвfdp.exe", `a"b<c>.txt`: "a_b_c_.txt", "/": "_", strings.Repeat("я", 300) + ".jpeg": strings.Repeat("я", 115) + ".jpeg",
	} {
		if got := cleanFileName(in); got != want {
			t.Errorf("%q: %q, нужно %q", in, got, want)
		}
	}
}

// Данные не должны ронять разбор и зацикливать его.
func FuzzObjects(f *testing.F) {
	f.Add([]byte(get("/a")), []byte(reply("Content-Encoding: gzip\r\n", gz("x"))), uint8(3))
	f.Add([]byte("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n"), []byte("HTTP/1.1 200\r\n\r\nHTTP/1.1 "), uint8(0))
	f.Add([]byte("PASV\r\nRETR a\r\n"), []byte("227 (1,1,1,1,1,1)\r\n"), uint8(200))
	f.Fuzz(func(t *testing.T, req, resp []byte, mix uint8) {
		if len(req)+len(resp) > 1<<16 {
			return
		}
		port := uint16(80)
		if mix > 128 {
			port = 21
		}
		c := newTalk(t, 50000, port)
		c.segment = 40 + int(mix)
		c.send(0, string(req)).send(1, string(resp))
		if n := len(c.pkts); mix%2 == 1 && n > 4 {
			c.pkts = append(c.pkts[:3], c.pkts[4:]...)
			c.pkts[2], c.pkts[len(c.pkts)-1] = c.pkts[len(c.pkts)-1], c.pkts[2]
		}
		s := sessionOf(t, c.pkts)
		list, err := s.ObjectList(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range list.Objects {
			if strings.ContainsAny(o.Name, "/\\\x00") || o.Name == "" {
				t.Fatalf("имя %q", o.Name)
			}
			if _, _, err := s.Object(t.Context(), o.ID); err != nil {
				t.Fatalf("%+v: %v", o, err)
			}
		}
	})
}

// Ожидание очереди прерывается вместе с запросом.
func TestObjectsQueueIsCancelled(t *testing.T) {
	s := sessionOf(t)
	ctx, cancel := context.WithCancel(t.Context())
	err := s.lockObjects(ctx)
	cancel()
	if _, err2 := s.ObjectList(ctx, ""); err != nil || !errors.Is(err2, context.Canceled) {
		t.Errorf("%v %v", err, err2)
	}
	s.unlockObjects()
	if _, err := s.ObjectList(t.Context(), ""); err != nil {
		t.Error(err)
	}
}
