package collector

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func auditOne(t *testing.T, ports ...OpenPort) *AuditScan {
	t.Helper()
	var done atomic.Int64
	total := 0
	r, err := auditDevice(t.Context(), "127.0.0.1", ports, false, func(n int) { total = n }, &done)
	if err != nil || int(done.Load()) != total {
		t.Fatalf("%v, шагов %d из %d", err, done.Load(), total)
	}
	return r
}

func ids(r *AuditScan) string {
	var res []string
	for _, f := range r.Findings {
		res = append(res, strings.TrimSpace(f.ID+" "+f.Proof))
	}
	return strings.Join(res, "; ")
}

func webPort(t *testing.T, s *httptest.Server) OpenPort {
	return OpenPort{Port: port(t, s.Listener.Addr().String()), Name: webAppName}
}

func TestAuditWeb(t *testing.T) {
	const form = `<form><input name=p type="password"></form>`
	var elsewhere atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want string
	}{
		"пусто": {func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, ""},
		"basic": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(401)
		}, "http-basic"},
		"форма после перехода": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/login", 302)
				return
			}
			w.Header().Set("X-Frame-Options", "DENY")
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1"})
			io.WriteString(w, form)
		}, "http-login; web-headers HttpOnly"},
		"переход на https":       {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "https://router.example/", 301) }, ""},
		"переход на чужой адрес": {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 302) }, ""},
		"на всё отвечает 200":    {func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "<html>A=1 PK DB</html>") }, ""},
		"забытые файлы": {func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				io.WriteString(w, "<title>Index of /</title>")
			case "/.git/HEAD":
				io.WriteString(w, "ref: refs/heads/main\n")
			case "/.env":
				io.WriteString(w, "# x\nDB_PASS=TOPSECRET\n")
			case "/metrics":
				io.WriteString(w, "# HELP go_info x\n")
			default:
				http.NotFound(w, r)
			}
		}, "page-secret /.git/HEAD; page-secret /.env; dir-list /; page-service /metrics"},
	} {
		s := httptest.NewServer(c.h)
		r := auditOne(t, webPort(t, s))
		if got := ids(r); got != c.want {
			t.Errorf("%s: %q, нужно %q", name, got, c.want)
		}
		if strings.Contains(ids(r), "TOPSECRET") {
			t.Error("содержимое файла попало в отчёт")
		}
		s.Close()
	}
	if elsewhere.Load() != 0 {
		t.Error("агент ушёл по переходу на другой адрес")
	}
}

func TestAuditTLS(t *testing.T) {
	serve := func(cfg *tls.Config) *httptest.Server {
		s := httptest.NewUnstartedServer(http.NotFoundHandler())
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.TLS = cfg
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	has := func(name string, cfg *tls.Config, want ...string) {
		t.Helper()
		got := ids(auditOne(t, webPort(t, serve(cfg))))
		for _, w := range []string{"tls-old", "tls-only-old", "tls-cipher"} {
			if strings.Contains(got, w) != slices.Contains(want, w) {
				t.Errorf("%s: %s", name, got)
			}
		}
	}
	has("современный", &tls.Config{MinVersion: tls.VersionTLS12})
	has("старые версии", &tls.Config{MinVersion: tls.VersionTLS10}, "tls-old")
	has("только старые", &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}, "tls-only-old")
	has("слабые шифры", &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: allCiphers()}, "tls-cipher")

	a := &auditor{res: &AuditScan{}}
	a.cert(443, serve(nil).Certificate(), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
	if got := ids(a.res); !strings.Contains(got, "cert-expired 2084-01-29") {
		t.Error(got)
	}
}

func kexInit(lists ...string) []byte {
	b := append([]byte{0, 20}, make([]byte, 16)...)
	for i := range 10 {
		s := ""
		if i < len(lists) {
			s = lists[i]
		}
		b = append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
	}
	return append(b, 0, 0, 0, 0, 0)
}

// listen отвечает на каждое соединение функцией f.
func listen(t *testing.T, f func(net.Conn)) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); f(c) }()
		}
	}()
	return port(t, l.Addr().String())
}

func TestAuditSSH(t *testing.T) {
	for _, c := range []struct {
		banner string
		kex    []byte
		want   string
	}{
		{"SSH-2.0-OpenSSH_10.0", kexInit("curve25519-sha256", "ssh-ed25519,rsa-sha2-512,ssh-rsa", "aes256-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-256"), ""},
		{"SSH-2.0-dropbear_2012.55", kexInit("diffie-hellman-group1-sha1", "ssh-rsa,ssh-dss", "aes128-ctr,3des-cbc", "3des-cbc,none", "hmac-md5", "hmac-md5"),
			"ssh-none; ssh-weak diffie-hellman-group1-sha1, ssh-rsa, ssh-dss, 3des-cbc, hmac-md5"},
		{"SSH-1.5-old", nil, "ssh-v1 SSH-1.5-old"},
		{"SSH-2.0-cut", []byte{0, 20, 1}, ""},
	} {
		var sent atomic.Value
		p := listen(t, func(conn net.Conn) {
			io.WriteString(conn, "hello\r\n"+c.banner+"\r\n")
			conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(c.kex))), c.kex...))
			b, _ := io.ReadAll(conn)
			sent.Store(string(b))
		})
		r := auditOne(t, OpenPort{Port: p, Banner: c.banner})
		if got := ids(r); got != c.want {
			t.Errorf("%s: %q, нужно %q", c.banner, got, c.want)
		}
		time.Sleep(20 * time.Millisecond)
		if s, _ := sent.Load().(string); s != "" && s != "SSH-2.0-PacketPulse\r\n" {
			t.Errorf("серверу ушло лишнее: %q", s)
		}
	}
}

func smbServer(v1 bool, mode byte) func(net.Conn) {
	return func(c net.Conn) {
		head := make([]byte, 4)
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint32(head))
		io.ReadFull(c, b)
		var ans []byte
		if bytes.HasPrefix(b, []byte("\xfeSMB")) && mode > 0 {
			ans = make([]byte, 64+65)
			copy(ans, "\xfeSMB")
			ans[64], ans[66] = 65, mode
		} else if bytes.HasPrefix(b, []byte("\xffSMB")) && v1 {
			ans = make([]byte, 80)
			copy(ans, "\xffSMB\x72")
			ans[32] = 17
		} else {
			return
		}
		c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(ans))), ans...))
	}
}

func TestAuditSMB(t *testing.T) {
	for _, c := range []struct {
		v1   bool
		mode byte
		want string
	}{{false, 3, ""}, {false, 1, "smb-sign"}, {true, 1, "smb-v1; smb-sign"}, {true, 0, "smb-v1"}, {false, 0, ""}} {
		a := &auditor{t.Context(), "127.0.0.1", &atomic.Int64{}, &AuditScan{}}
		a.smb(listen(t, smbServer(c.v1, c.mode)))
		if got := ids(a.res); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// Принтеру на незнакомый порт и на порты UDP аудит ничего не шлёт.
func TestAuditLeavesPrinterAlone(t *testing.T) {
	var hits atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer s.Close()
	p := webPort(t, s)
	r, err := auditDevice(t.Context(), "127.0.0.1", []OpenPort{p, {Port: 9100, Name: "x"}, {Port: p.Port, Proto: "udp", Name: webAppName}}, true, func(int) {}, &atomic.Int64{})
	if err != nil || hits.Load() != 0 || len(r.Checked) != 0 {
		t.Errorf("%v, запросов %d, %+v", err, hits.Load(), r)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := auditDevice(ctx, "127.0.0.1", []OpenPort{p}, false, func(int) {}, &atomic.Int64{}); err == nil {
		t.Error("отмена не сработала")
	}
}

func TestAuditTextsAreTranslated(t *testing.T) {
	b, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	for id, x := range auditTexts {
		if !slices.Contains([]string{"bad", "warn", "info"}, x[0]) {
			t.Errorf("%s: уровень %q", id, x[0])
		}
		for _, s := range x[1:] {
			if !strings.Contains(string(b), "\n  "+strconv.Quote(s)+": ") {
				t.Errorf("нет перевода: %q", s)
			}
		}
	}
	for _, p := range auditPages {
		if _, ok := auditTexts[p.id]; !ok || !strings.HasPrefix(p.path, "/") {
			t.Errorf("%+v", p)
		}
	}
}

func TestAuditFixes(t *testing.T) {
	at := time.Now()
	r := DevCheck{Audit: &AuditScan{At: at}}
	r.Audit.add("page-service", 80, "/metrics")
	r.Audit.add("smb-v1", 445, "")
	r.Audit.add("cert-self", 443, "")
	fs := deviceFixes(Device{IP: "192.0.2.5"}, r)
	sortFixes(fs)
	if len(fs) != 2 || fs[0].Port != 445 || fs[0].Level != "bad" || fs[1].Proof != "/metrics" || fs[1].Do == "" {
		t.Errorf("%+v", fs)
	}
	// Сервис закрыли после аудита.
	r.Ports = &PortScan{At: at.Add(time.Minute), Ports: tcpPorts(80)}
	r.PortLog = []PortDiff{{Changes: []PortChange{{Port: 445, Kind: portClosed}}}}
	if fs = deviceFixes(Device{}, r); len(fs) != 1 || fs[0].Port != 80 {
		t.Errorf("%+v", fs)
	}
}

func FuzzAuditReplies(f *testing.F) {
	f.Add(kexInit("a,b", "ssh-rsa"))
	f.Add([]byte("\xfeSMB"))
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x00\x20\x00\x14"))
	f.Fuzz(func(t *testing.T, b []byte) {
		o, _ := parseKexInit(b)
		o.weak()
		smb2Signing(b)
		smb1Accepted(b)
		sshHello(struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(b), io.Discard})
	})
}
