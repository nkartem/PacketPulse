package collector

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeDNS отвечает из таблицы; имена из broken «не отвечают».
type fakeDNS struct {
	ip     map[string][]netip.Addr
	mx     map[string][]*net.MX
	ns     map[string][]*net.NS
	txt    map[string][]string
	broken map[string]bool
}

func answer[T any](f fakeDNS, m map[string][]T, name string) ([]T, error) {
	name = strings.TrimSuffix(name, ".")
	if f.broken[name] {
		return nil, &net.DNSError{Err: "timeout", IsTimeout: true}
	}
	if len(m[name]) == 0 {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	return m[name], nil
}

func (f fakeDNS) LookupNetIP(_ context.Context, _, h string) ([]netip.Addr, error) {
	return answer(f, f.ip, h)
}
func (f fakeDNS) LookupMX(_ context.Context, n string) ([]*net.MX, error) { return answer(f, f.mx, n) }
func (f fakeDNS) LookupNS(_ context.Context, n string) ([]*net.NS, error) { return answer(f, f.ns, n) }
func (f fakeDNS) LookupTXT(_ context.Context, n string) ([]string, error) { return answer(f, f.txt, n) }

func useDomainNet(t *testing.T, dns fakeDNS, h http.HandlerFunc) {
	srv := httptest.NewServer(h)
	r, a, b := domainResolver, domainRDAPURL, certLogURL
	domainResolver, domainRDAPURL, certLogURL = dns, srv.URL+"/rdap/", srv.URL+"/log"
	t.Cleanup(func() { srv.Close(); domainResolver, domainRDAPURL, certLogURL = r, a, b })
}

func titles(r *DomainReport) string {
	var s []string
	for _, f := range r.Findings {
		s = append(s, f.Level+" "+f.Title)
	}
	return strings.Join(s, "\n")
}

func TestCleanDomain(t *testing.T) {
	for in, want := range map[string]string{
		" Example.COM. ": "example.com", "www.example.com": "example.com", "a.b.example.co.uk": "a.b.example.co.uk", "xn--e1afmkfd.xn--p1ai": "xn--e1afmkfd.xn--p1ai",
		"me.github.io": "me.github.io", "www.com": "www.com",
		"": "", "com": "", "co.uk": "", "nas.local": "", "router.home": "", "192.0.2.1": "", "localhost": "", "a..com": "", "-a.com": "",
		"a.com/x": "", "a.com?b": "", "a b.com": "", "пример.рф": "", "a.com:443": "", strings.Repeat("a.", 130) + "com": "",
	} {
		if got, err := CleanDomain(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

func TestCheckDomain(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	exp := time.Now().Add(5 * 24 * time.Hour).UTC().Format(time.RFC3339)
	useDomainNet(t, fakeDNS{
		ip:  map[string][]netip.Addr{"example.com": {netip.MustParseAddr("192.168.0.10")}},
		mx:  map[string][]*net.MX{"example.com": {{Host: "mx.example.net.", Pref: 10}}},
		ns:  map[string][]*net.NS{"example.com": {{Host: "ns1.example.net."}}},
		txt: map[string][]string{"example.com": {"v=spf1 +all"}, "_dmarc.example.com": {"v=DMARC1; p=none"}, "my._domainkey.example.com": {"p=" + base64.StdEncoding.EncodeToString(der)}},
	}, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/rdap/") {
			w.Write([]byte(`{"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Registrar"]]]}],
				"events":[{"eventAction":"expiration","eventDate":"` + exp + `"}],"secureDNS":{"delegationSigned":false}}`))
			return
		}
		if r.URL.Query().Get("after") != "" {
			w.Write([]byte("[]"))
			return
		}
		w.Write([]byte(`[{"id":"7","dns_names":["*.example.com","shop.example.com","other.example.net","<b>.example.com"],"issuer":{"friendly_name":"CA"},"not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}]`))
	})
	r, err := CheckDomain(t.Context(), "www.example.com", "my")
	if err != nil {
		t.Fatal(err)
	}
	got := titles(r)
	for _, want := range []string{"bad SPF разрешает слать письма кому угодно", "warn DMARC только наблюдает", "warn Ключ DKIM короткий", "warn Домен ведёт на адрес домашней сети",
		"warn Только один сервер имён", "warn Регистрация домена скоро кончится", "info Ответы DNS не подписаны (DNSSEC)", "info Отчёты DMARC никуда не приходят"} {
		if !strings.Contains(got, want) {
			t.Errorf("нет %q:\n%s", want, got)
		}
	}
	if len(r.Certs) != 0 {
		t.Errorf("к адресу домашней сети подключаться нельзя: %+v", r.Certs)
	}
	if !slices.Equal(r.Names, []string{"*.example.com", "shop.example.com"}) || r.Reg == nil || r.Reg.Registrar != "Example Registrar" || len(r.Log) != 1 {
		t.Errorf("%v %+v %+v", r.Names, r.Reg, r.Log)
	}
	if r.Findings[0].Level != "bad" {
		t.Error("важное должно идти первым")
	}
}

// Сервер не ответил — не значит, что записи нет.
func TestCheckDomainUnknown(t *testing.T) {
	fail := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }
	useDomainNet(t, fakeDNS{
		mx:     map[string][]*net.MX{"example.com": {{Host: "mx.example.net.", Pref: 10}}},
		broken: map[string]bool{"_dmarc.example.com": true, "_mta-sts.example.com": true, "google._domainkey.example.com": true},
		txt:    map[string][]string{"example.com": {"v=spf1 redirect=_spf.example.net"}},
	}, fail)
	r, err := CheckDomain(t.Context(), "example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	got := titles(r)
	if strings.Contains(got, "bad ") || !strings.Contains(got, "Не удалось проверить DMARC") || !strings.Contains(got, "Не удалось проверить DKIM") || !strings.Contains(got, "Не удалось проверить SPF") {
		t.Error(got)
	}
	if !strings.Contains(r.LogNote, "подождать") {
		t.Error(r.LogNote)
	}
	useDomainNet(t, fakeDNS{}, fail)
	if _, err := CheckDomain(t.Context(), "example.com", ""); err != ErrDomainNone {
		t.Error(err)
	}
	useDomainNet(t, fakeDNS{broken: map[string]bool{"example.com": true}}, fail)
	if _, err := CheckDomain(t.Context(), "example.com", ""); err != ErrDomainDNS {
		t.Error(err)
	}
	if _, err := CheckDomain(t.Context(), "example.com", "a b"); err != ErrDKIMName {
		t.Error(err)
	}
}

func TestSPF(t *testing.T) {
	loop := map[string][]string{"a.example.com": {"v=spf1 include:b.example.com ~all"}, "b.example.com": {"v=spf1 include:a.example.com a mx -all"}, "r.example.com": {"v=spf1 redirect=b.example.com"}}
	useDomainNet(t, fakeDNS{txt: loop}, http.NotFound)
	for rec, want := range map[string]string{"v=spf1 -all": "-", "v=spf1 a ~all": "~", "v=spf1 ALL": "+", "v=spf1 ?all": "?", "v=spf1 a": "none", "v=spf1": "none",
		"v=spf1 redirect=b.example.com": "-", "v=spf1 redirect=none.example.com": "unknown", "v=spf1 redirect=x/../y": "unknown"} {
		if got := spfAll(t.Context(), rec, 0); got != want {
			t.Errorf("%s: %s", rec, got)
		}
	}
	if n, ok := spfLookups(t.Context(), loop["a.example.com"][0], map[string]bool{"a.example.com": true}); n != 4 || !ok {
		t.Errorf("%d %v", n, ok)
	}
	if n, _ := spfLookups(t.Context(), "v=spf1"+strings.Repeat(" a:x.example.com/24", 11)+" ip4:192.0.2.0/24 -all", map[string]bool{}); n != 11 {
		t.Error(n)
	}
}

func TestDKIMBits(t *testing.T) {
	ed := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for rec, want := range map[string]bool{"v=DKIM1; k=ed25519; p=" + ed: true, "v=DKIM1; p=": false, "v=DMARC1; p=none": false, "v=spf1 -all": false, "p=!!!": false, "": false} {
		if _, ok := dkimBits(rec); ok != want {
			t.Errorf("%q: %v", rec, ok)
		}
	}
}

func TestReadSiteCert(t *testing.T) {
	make := func(name string, to time.Time) (tls.Certificate, *x509.CertPool) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, DNSNames: []string{name}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: to,
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		x, _ := x509.ParseCertificate(der)
		pool := x509.NewCertPool()
		pool.AddCert(x)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
	}
	later := time.Now().Add(100 * 24 * time.Hour)
	for _, c := range []struct {
		name  string
		to    time.Time
		trust bool
		want  string
	}{{"example.com", later, true, "ok"}, {"example.com", later, false, "untrusted"}, {"example.net", later, true, "name"}, {"example.com", time.Now().Add(-time.Hour), true, "expired"}} {
		cert, pool := make(c.name, c.to)
		if !c.trust {
			pool = x509.NewCertPool()
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if conn, err := ln.Accept(); err == nil {
				conn.(*tls.Conn).Handshake()
				conn.Close()
			}
		}()
		sc, ok := readSiteCert(t.Context(), netip.MustParseAddrPort(ln.Addr().String()), "example.com", pool)
		if ln.Close(); !ok || sc.State != c.want || sc.Issuer != "Test CA" {
			t.Errorf("%s: %v %+v", c.want, ok, sc)
		}
	}
}

func TestPublicAddr(t *testing.T) {
	for a, want := range map[string]bool{"8.8.8.8": true, "2001:4860:4860::8888": true, "192.168.1.1": false, "10.0.0.1": false, "127.0.0.1": false, "::1": false, "169.254.1.1": false,
		"100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "::ffff:192.168.1.1": false, "fe80::1": false, "fd00::1": false, "64:ff9b::c0a8:101": false} {
		if publicAddr(netip.MustParseAddr(a)) != want {
			t.Error(a)
		}
	}
}

// Каждая русская строка из domain.go должна быть в словаре целиком.
func TestDomainTranslated(t *testing.T) {
	dict, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "domain.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	cyr := regexp.MustCompile(`[А-Яа-яЁё]`)
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if s, _ := strconv.Unquote(lit.Value); cyr.MatchString(s) && s != errDomainHTTP.Error() && !strings.Contains(string(dict), strconv.Quote(s)+":") {
			t.Errorf("нет перевода: %s", s)
		}
		return true
	})
}
