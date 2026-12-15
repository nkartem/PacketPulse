package collector

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Каждый текст справочника должен быть переведён целиком.
func TestPortTextsAreTranslated(t *testing.T) {
	b, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{unknownPortName, unknownPortDesc}
	for _, p := range knownPorts {
		texts = append(texts, p.name, p.desc)
	}
	texts = append(texts, "Показ фото и видео с телефона или компьютера на телевизоре.")
	for _, s := range udpServices {
		texts = append(texts, s.name, s.desc)
	}
	for _, s := range texts {
		if strings.ContainsFunc(s, func(r rune) bool { return r >= 'А' && r <= 'я' }) && !strings.Contains(string(b), "\n  "+strconv.Quote(s)+": ") {
			t.Errorf("нет перевода: %q", s)
		}
	}
}

func TestFindProducts(t *testing.T) {
	for text, want := range map[string]string{
		"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u1\r\n": "OpenSSH 8.4p1 cpe:2.3:a:openbsd:openssh:8.4:p1:*:*:*:*:*:* true",
		"SSH-2.0-OpenSSH_9.9":                        "OpenSSH 9.9 cpe:2.3:a:openbsd:openssh:9.9:*:*:*:*:*:*:* false",
		"SSH-2.0-dropbear_2019.78":                   "Dropbear SSH 2019.78 cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2019.78:*:*:*:*:*:*:* false",
		"dnsmasq-2.80":                               "dnsmasq 2.80 cpe:2.3:a:thekelleys:dnsmasq:2.80:*:*:*:*:*:*:* false",
		"Linux/4.4 UPnP/1.1 MiniUPnPd/2.1":           "MiniUPnPd 2.1 cpe:2.3:a:miniupnp_project:miniupnpd:2.1:*:*:*:*:*:*:* false",
		"nginx":                                      "", "HTTP": "", "": "",
	} {
		got := ""
		for _, p := range findProducts(text) {
			got += fmt.Sprintf("%s %s %s %v", p.Name, p.Version, p.CPE, p.Distro)
		}
		if got != want {
			t.Errorf("%q: %q, нужно %q", text, got, want)
		}
	}
	if n := len(findProducts("Apache/2.4.38 (Debian) OpenSSL/1.1.1d PHP/7.3.9")); n != 3 {
		t.Errorf("программ %d, нужно 3", n)
	}
}

func TestSearchableModel(t *testing.T) {
	for m, want := range map[string]bool{"Archer C7": true, "HG8245H": true, "Router": false, "1.0": false, "": false,
		"X1&apiKey=1": false, "модель 5": false, strings.Repeat("a1", 30): false} {
		if searchableModel(m) != want {
			t.Errorf("%q: нужно %v", m, want)
		}
	}
}

func port(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

func TestPortsAreFoundAndIdentified(t *testing.T) {
	ssh, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ssh.Close()
	go func() {
		for {
			c, err := ssh.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-OpenSSH_8.4p1\r\n"))
			c.Close()
		}
	}()
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "lighttpd/1.4.35")
		w.Write([]byte("<html><title> My\n router </title>"))
	})
	web, tlsWeb := httptest.NewServer(page), httptest.NewTLSServer(page)
	defer web.Close()
	defer tlsWeb.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	pSSH, pWeb, pTLS, pClosed := port(t, ssh.Addr().String()), port(t, web.Listener.Addr().String()), port(t, tlsWeb.Listener.Addr().String()), port(t, closed.Addr().String())
	closed.Close()

	var done atomic.Int64
	open, answered := dialPorts(t.Context(), "127.0.0.1", []int{pSSH, pWeb, pClosed}, 2, time.Second, &done)
	if len(open) != 2 || answered != 3 || done.Load() != 3 {
		t.Fatalf("открыто %v, ответили %d, проверено %d", open, answered, done.Load())
	}
	if p := identifyPort(t.Context(), "127.0.0.1", pSSH, false); p.Name != "SSH" || len(p.Products) != 1 || p.Products[0].Version != "8.4p1" {
		t.Errorf("SSH: %+v", p)
	}
	for _, n := range []int{pWeb, pTLS} {
		if p := identifyPort(t.Context(), "127.0.0.1", n, false); p.Name != "Веб-приложение" || len(p.Products) != 1 {
			t.Errorf("веб: %+v", p)
		}
	}
	if p := identifyPort(t.Context(), "127.0.0.1", pWeb, false); p.Title != "My router" {
		t.Errorf("заголовок %q", p.Title)
	}
}

// Принтер напечатал бы запрос, поэтому на незнакомые порты ничего не шлём.
func TestPrinterIsNotProbed(t *testing.T) {
	var hits atomic.Int64
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer web.Close()
	identifyPort(t.Context(), "127.0.0.1", port(t, web.Listener.Addr().String()), true)
	if hits.Load() != 0 {
		t.Error("на незнакомый порт принтера ушёл запрос")
	}
	for _, p := range []int{515, 9100} {
		if knownPorts[p].probe != probeNone {
			t.Errorf("порт печати %d нельзя опрашивать", p)
		}
	}
}

func TestQuickCheckKeepsEarlierFinds(t *testing.T) {
	got := portList(false, &PortScan{Ports: []OpenPort{{Port: 45678}, {Port: 10001, Proto: "udp"}}}, 44743, 0)
	if len(got) != len(knownPorts)+2 || !slices.Contains(got, 44743) || !slices.Contains(got, 45678) {
		t.Errorf("портов %d", len(got))
	}
	if n := len(portList(true, nil)); n != allPorts {
		t.Errorf("полная проверка: %d портов", n)
	}
}

func TestUPnPPort(t *testing.T) {
	for loc, want := range map[string]int{
		"http://192.168.1.1:44743/rootDesc.xml": 44743,
		"http://192.168.1.2:80/":                0, // чужой адрес
		"http://192.168.1.1/":                   0,
		"http://192.168.1.1:99999/":             0,
		"мусор":                                 0,
	} {
		if got := upnpPort("192.168.1.1", loc); got != want {
			t.Errorf("%s: %d, нужно %d", loc, got, want)
		}
	}
}

const nvdAnswer = `{"vulnerabilities":[
 {"cve":{"id":"CVE-2020-0001","published":"2020-01-02T10:00:00","vulnStatus":"Analyzed","descriptions":[{"lang":"es","value":"no"},{"lang":"en","value":"Old  bug"}],
  "metrics":{"cvssMetricV2":[{"type":"Primary","cvssData":{"baseScore":5.0},"baseSeverity":"MEDIUM"}]}}},
 {"cve":{"id":"CVE-2021-0002","published":"2021-01-02T10:00:00","vulnStatus":"Analyzed","cisaExploitAdd":"2021-02-01","descriptions":[],
  "metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":1.0,"baseSeverity":"LOW"}},{"type":"Primary","cvssData":{"baseScore":4.1,"baseSeverity":"MEDIUM"}}]}}},
 {"cve":{"id":"CVE-2022-0003","published":"2022-01-02T10:00:00","vulnStatus":"Analyzed","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}},
 {"cve":{"id":"CVE-2022-0004","vulnStatus":"Rejected"}},
 {"cve":{"id":"CVE-2022-0005","cveTags":[{"tags":["disputed"]}]}},
 {"cve":{"id":"<script>"}}]}`

func TestVulnsAreCheckedSortedAndCached(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if q := r.URL.Query(); q.Get("cpeName") != "cpe:2.3:a:openbsd:openssh:8.4:p1:*:*:*:*:*:*" || !q.Has("isVulnerable") {
			t.Errorf("запрос %s", r.URL.RawQuery)
		}
		w.Write([]byte(nvdAnswer))
	}))
	defer srv.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	n := &nvdClient{url: srv.URL}
	ssh := findProducts("SSH-2.0-OpenSSH_8.4p1")
	ports := []OpenPort{{Port: 22, Products: ssh}, {Port: 2222, Products: ssh}}
	for range 2 {
		res, err := checkVulns(t.Context(), n, st, vulnTarget{ports: ports, model: "Router"}, func(int, int) {})
		if err != nil || res.Error != "" {
			t.Fatal(err, res.Error)
		}
		var ids []string
		for _, v := range res.Vulns {
			ids = append(ids, v.ID)
		}
		if got := strings.Join(ids, " "); got != "CVE-2021-0002 CVE-2022-0003 CVE-2020-0001" {
			t.Errorf("порядок: %s", got)
		}
		if v := res.Vulns[0]; v.Score != 4.1 || !v.Exploited || v.Product != "OpenSSH 8.4p1" || v.Port != 22 {
			t.Errorf("%+v", v)
		}
		if v := res.Vulns[2]; v.Severity != "medium" || v.Desc != "Old bug" || v.Published != "2020-01-02" {
			t.Errorf("%+v", v)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("запросов %d, нужен 1: второй раз ответ берётся из кеша", hits.Load())
	}
}

// Сбой базы нельзя показать как «уязвимостей нет».
func TestVulnBaseFailureIsReported(t *testing.T) {
	for _, h := range []http.HandlerFunc{
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) },
		func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) },
	} {
		srv := httptest.NewServer(h)
		res, err := checkVulns(context.Background(), &nvdClient{url: srv.URL}, nil, vulnTarget{ports: []OpenPort{{Port: 22, Products: findProducts("OpenSSH_8.4")}}}, func(int, int) {})
		srv.Close()
		if err != nil || res.Error == "" || len(res.Checked) != 0 {
			t.Errorf("%v %+v", err, res)
		}
	}
}

func TestDueDevice(t *testing.T) {
	now := time.Now()
	fresh, old := &PortScan{At: now.Add(-time.Hour)}, &PortScan{At: now.Add(-25 * time.Hour)}
	s := &checkState{tried: map[string]time.Time{"d": now.Add(-time.Minute)}, results: map[string]DevCheck{
		"a": {Ports: fresh, Vulns: &VulnScan{At: now.Add(-time.Hour)}},
		"b": {Ports: old, Vulns: &VulnScan{At: now.Add(-25 * time.Hour)}},
		"c": {Ports: fresh, Vulns: &VulnScan{At: now, Error: "нет связи"}},
	}}
	dev := func(mac string) Device { return Device{IP: "192.168.1.5", MAC: mac, Online: true} }
	self, off, public := dev("e"), dev("f"), dev("g")
	self.IsSelf, off.Online, public.IP = true, false, "8.8.8.8"
	for _, c := range []struct {
		devs  []Device
		want  string
		ports bool
	}{
		{[]Device{dev("a"), dev("b"), dev("c")}, "b", true},
		{[]Device{dev("a"), dev("c")}, "c", false}, // повторяем только сверку с базой
		{[]Device{dev("b"), dev("new")}, "new", true},
		{[]Device{dev("a"), dev("d"), self, off, public}, "", false},
	} {
		d, ports, ok := s.due(c.devs, now)
		if d.MAC != c.want || ports != c.ports || ok != (c.want != "") {
			t.Errorf("выбрано %q (порты %v), нужно %q", d.MAC, ports, c.want)
		}
	}
	s.jobs = map[string]*checkJob{"x": {}}
	if _, _, ok := s.due([]Device{dev("new")}, now); ok {
		t.Error("вторая автопроверка одновременно с первой")
	}
}

func TestAutoCheckOnlyInHomeNetwork(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c := New(time.Minute)
	c.initChecks(st, true, nil)
	lan := func(router, subnet string) LANInfo {
		return LANInfo{Subnet: subnet, Devices: []Device{{MAC: router, IsRouter: true}}}
	}
	expect := func(l LANInfo, can, on bool) {
		t.Helper()
		if a, b := c.autoCheck(l); a != can || b != on {
			t.Errorf("%s: %v %v, нужно %v %v", l.Subnet, a, b, can, on)
		}
	}
	home, cafe := lan("home", "192.168.1.0/24"), lan("cafe", "192.168.2.0/24")
	expect(home, true, false) // сеть ещё не записана
	st.AddDevice("home", "m1", "", time.Unix(100, 0))
	st.AddDevice("cafe", "m2", "", time.Unix(200, 0))
	expect(home, true, true)
	expect(cafe, true, false)
	expect(lan("home", "10.0.0.0/16"), false, false)
	st.SetAutoCheck("home", false)
	st.SetAutoCheck("cafe", true)
	c.initChecks(st, true, nil)
	expect(home, true, false)
	expect(cafe, true, true)
	c.initChecks(st, false, nil)
	expect(home, false, false)
}

func TestVulnEventOnlyForNewAndSerious(t *testing.T) {
	d := Device{IP: "192.168.1.5", Custom: "NAS"}
	cur := &VulnScan{Vulns: []Vuln{{ID: "CVE-1", Score: 9.8, Product: "nginx 1.0"}, {ID: "CVE-2", Score: 5, Exploited: true}, {ID: "CVE-3", Score: 8}, {ID: "CVE-4", Score: 10, ByModel: true}}}
	if e := vulnEvent(d, nil, cur); e == nil || e.Text != "NAS · 192.168.1.5 · nginx 1.0, CVE-1 и ещё 1" {
		t.Errorf("%+v", e)
	}
	if e := vulnEvent(d, cur, cur); e != nil {
		t.Errorf("повторное уведомление: %+v", e)
	}
}
