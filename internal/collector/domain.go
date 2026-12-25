package collector

import (
	"cmp"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Сводка по своему домену: DNS, регистрация, сертификаты и защита почты.
// Смотрим только открытые записи и сертификат сайта, ничего не перебираем.
// Если сервер не ответил, так и пишем: «записи нет» и «не узнали» — разное.

// DomainReport это вся сводка по домену.
type DomainReport struct {
	Domain   string          `json:"domain"`
	Time     time.Time       `json:"time"`
	Findings []DomainFinding `json:"findings"`
	DNS      []DomainRecord  `json:"dns"`
	Reg      *DomainReg      `json:"reg,omitempty"`
	Certs    []SiteCert      `json:"certs"`
	Log      []LoggedCert    `json:"log"`
	Names    []string        `json:"names"`
	LogNote  string          `json:"logNote,omitempty"`
	Mail     []DomainRecord  `json:"mail"`
}

// DomainFinding: Detail — данные из интернета, остальное переводит страница.
type DomainFinding struct {
	Level  string `json:"level"` // bad, warn, info, good
	Title  string `json:"title"`
	Text   string `json:"text"`
	Detail string `json:"detail,omitempty"`
}

type DomainRecord struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Owner string `json:"owner,omitempty"`
}

type DomainReg struct {
	Name       string   `json:"name"`
	Registrar  string   `json:"registrar,omitempty"`
	Registered string   `json:"registered,omitempty"`
	Expires    string   `json:"expires,omitempty"`
	Status     []string `json:"status,omitempty"`
	DNSSEC     *bool    `json:"dnssec,omitempty"`
}

// SiteCert — сертификат, который сайт показал сейчас.
type SiteCert struct {
	Host    string    `json:"host"`
	Addr    string    `json:"addr,omitempty"`
	Issuer  string    `json:"issuer,omitempty"`
	Names   []string  `json:"names,omitempty"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Version string    `json:"version,omitempty"`
	State   string    `json:"state"` // ok, expired, name, untrusted, none
}

// LoggedCert — действующий сертификат из публичных журналов.
type LoggedCert struct {
	Issuer string    `json:"issuer"`
	Names  []string  `json:"names"`
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
}

var (
	ErrDomainName = errors.New("это не похоже на домен в интернете, пример: example.com")
	ErrDKIMName   = errors.New("селектор DKIM состоит из латинских букв, цифр, точек и дефисов")
	ErrDomainNone = errors.New("такого домена нет: в DNS о нём ничего не записано")
	ErrDomainDNS  = errors.New("сервер DNS не ответил, попробуйте позже")
)

type domainDNS interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

var (
	domainResolver domainDNS = net.DefaultResolver
	domainRDAPURL            = "https://rdap.org/domain/"
	certLogURL               = "https://api.certspotter.com/v1/issuances"
	reDomain                 = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$`)
	reSelector               = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,60}[a-z0-9])?$`)
	// Селекторы известных почтовых служб: списка селекторов домена в DNS нет.
	dkimSelectors = []string{"default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "mail", "dkim", "smtp", "email", "key1",
		"mxvault", "protonmail", "fm1", "fm2", "fm3", "zoho", "mandrill", "everlytickey1", "sig1", "yandex", "mailru", "pm", "resend", "amazonses"}
)

const (
	maxDomainBody  = 4 << 20
	maxDomainNames = 500
	maxDomainCerts = 200
	maxDomainRecs  = 50
	maxCertPages   = 3
	maxSPFLookups  = 10
)

// CleanDomain приводит домен к виду example.com. Имена домашней сети
// (nas.local, router.home) не пропускает: им нечего делать в интернете.
func CleanDomain(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if len(s) > 253 || !reDomain.MatchString(s) {
		return "", ErrDomainName
	}
	if suffix, icann := publicsuffix.PublicSuffix(s); suffix == s || !icann && !strings.Contains(suffix, ".") {
		return "", ErrDomainName
	}
	if rest, ok := strings.CutPrefix(s, "www."); ok {
		if _, err := publicsuffix.EffectiveTLDPlusOne(rest); err == nil {
			s = rest
		}
	}
	return s, nil
}

// domainCheck копит сводку; части идут одновременно.
type domainCheck struct {
	mu  sync.Mutex
	rep DomainReport
}

func (c *domainCheck) find(level, title, text, detail string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rep.Findings = append(c.rep.Findings, DomainFinding{level, title, text, clip(detail, 500)})
}

func (c *domainCheck) mail(typ, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rep.Mail = append(c.rep.Mail, DomainRecord{Type: typ, Value: clip(value, 1000)})
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// CheckDomain собирает сводку. selector — имя ключа DKIM, если человек его знает.
func CheckDomain(ctx context.Context, name, selector string) (*DomainReport, error) {
	domain, err := CleanDomain(name)
	if err != nil {
		return nil, err
	}
	if selector = strings.ToLower(strings.TrimSpace(selector)); selector != "" && !reSelector.MatchString(selector) {
		return nil, ErrDKIMName
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	c := &domainCheck{rep: DomainReport{Domain: domain, Time: time.Now(), Findings: []DomainFinding{}, DNS: []DomainRecord{},
		Certs: []SiteCert{}, Log: []LoggedCert{}, Names: []string{}, Mail: []DomainRecord{}}}
	hasMX, err := c.dns(ctx, domain)
	if err != nil {
		return nil, err
	}
	org, _ := publicsuffix.EffectiveTLDPlusOne(domain)
	var wg sync.WaitGroup
	wg.Go(func() { c.registration(ctx, org) })
	wg.Go(func() { c.sites(ctx, domain) })
	wg.Go(func() { c.certLog(ctx, domain) })
	wg.Go(func() { c.spf(ctx, domain, hasMX) })
	wg.Go(func() { c.dmarc(ctx, domain, org) })
	wg.Go(func() { c.dkim(ctx, domain, selector, hasMX) })
	wg.Go(func() { c.mailTLS(ctx, domain, hasMX) })
	wg.Wait()

	rank := map[string]int{"bad": 0, "warn": 1, "info": 2, "good": 3}
	slices.SortFunc(c.rep.Findings, func(a, b DomainFinding) int {
		return cmp.Or(rank[a.Level]-rank[b.Level], strings.Compare(a.Title, b.Title))
	})
	slices.SortStableFunc(c.rep.Mail, func(a, b DomainRecord) int { return strings.Compare(a.Type, b.Type) })
	slices.SortFunc(c.rep.Certs, func(a, b SiteCert) int { return strings.Compare(a.Host, b.Host) })
	return &c.rep, nil
}

// notFound: сервер ответил, что записи нет. Остальные ошибки — «не узнали».
func notFound(err error) bool {
	var d *net.DNSError
	return errors.As(err, &d) && d.IsNotFound
}

// Точка в конце: иначе система допишет свой домен поиска.
func fqdn(s string) string { return strings.TrimSuffix(s, ".") + "." }

func (c *domainCheck) dns(ctx context.Context, domain string) (hasMX bool, err error) {
	var (
		wg                     sync.WaitGroup
		ips                    []netip.Addr
		mx                     []*net.MX
		ns                     []*net.NS
		txt                    []string
		ipE, mxE, nsE, txtE    error
		nullMX, nsUsed, isApex bool
	)
	wg.Go(func() { ips, ipE = domainResolver.LookupNetIP(ctx, "ip", fqdn(domain)) })
	wg.Go(func() { mx, mxE = domainResolver.LookupMX(ctx, fqdn(domain)) })
	wg.Go(func() { ns, nsE = domainResolver.LookupNS(ctx, fqdn(domain)) })
	wg.Go(func() { txt, txtE = domainResolver.LookupTXT(ctx, fqdn(domain)) })
	wg.Wait()
	if len(ips)+len(mx)+len(ns)+len(txt) == 0 {
		if notFound(ipE) && notFound(mxE) && notFound(nsE) && notFound(txtE) {
			return false, ErrDomainNone
		}
		return false, ErrDomainDNS
	}
	add := func(r DomainRecord) {
		if len(c.rep.DNS) < maxDomainRecs {
			c.rep.DNS = append(c.rep.DNS, r)
		}
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	private := false
	for i, ip := range ips {
		r := DomainRecord{Type: "A", Value: ip.Unmap().String()}
		if !ip.Unmap().Is4() {
			r.Type = "AAAA"
		}
		if !publicAddr(ip) {
			private = true
		} else if i < 6 {
			r.Owner = LookupASN(r.Value).ASName
		}
		add(r)
	}
	for _, m := range mx {
		host := strings.TrimSuffix(m.Host, ".")
		if host == "" {
			nullMX = true
			add(DomainRecord{Type: "MX", Value: fmt.Sprintf("%d .", m.Pref)})
			continue
		}
		hasMX = true
		add(DomainRecord{Type: "MX", Value: fmt.Sprintf("%d %s", m.Pref, host)})
	}
	for _, n := range ns {
		nsUsed = true
		add(DomainRecord{Type: "NS", Value: strings.TrimSuffix(n.Host, ".")})
	}
	for _, t := range txt {
		add(DomainRecord{Type: "TXT", Value: clip(t, 1000)})
	}
	org, _ := publicsuffix.EffectiveTLDPlusOne(domain)
	isApex = org == domain
	if private {
		c.find("warn", "Домен ведёт на адрес домашней сети", "Из интернета такой адрес не откроется, зато все видят, как устроена ваша сеть. Уберите запись, если она не нужна.", "")
	}
	if isApex && nsUsed && len(ns) == 1 {
		c.find("warn", "Только один сервер имён", "Если он откажет, перестанут работать и сайт, и почта. Обычно их два или больше.", strings.TrimSuffix(ns[0].Host, "."))
	}
	switch {
	case nullMX && !hasMX:
		c.find("good", "Домен не принимает почту", "Это прямо сказано в записи MX, поэтому письма на него никто не будет слать.", "")
	case !hasMX && notFound(mxE):
		c.find("info", "Почтовых серверов нет", "Записи MX нет. Если почта на этом домене не нужна, всё правильно.", "")
	}
	return hasMX, nil
}

// publicAddr: адрес из интернета. К остальным не подключаемся, чтобы чужая
// запись DNS не направила агента на устройства домашней сети.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && scopeOf(a.String()) == "internet" && !cgnat.Contains(a) && !nat64.Contains(a) && a.Zone() == ""
}

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	nat64 = netip.MustParsePrefix("64:ff9b::/16")
)

// ---------- регистрация ----------

func (c *domainCheck) registration(ctx context.Context, org string) {
	var r struct {
		Status   []string     `json:"status"`
		Entities []rdapEntity `json:"entities"`
		Events   []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		SecureDNS *struct {
			Signed *bool `json:"delegationSigned"`
		} `json:"secureDNS"`
	}
	if _, err := getDomainJSON(ctx, domainRDAPURL+url.PathEscape(org), "application/rdap+json", &r); err != nil {
		c.find("info", "Не удалось узнать, когда кончается регистрация", "Реестр этой зоны не ответил или не отдаёт такие сведения. Срок видно в кабинете регистратора.", "")
		return
	}
	reg := &DomainReg{Name: org, Status: r.Status}
	if len(reg.Status) > 20 {
		reg.Status = reg.Status[:20]
	}
	for _, e := range r.Entities {
		if slices.Contains(e.Roles, "registrar") {
			reg.Registrar = clip(vcardName(e.VCard), 200)
		}
	}
	for _, e := range r.Events {
		switch e.Action {
		case "registration":
			reg.Registered = e.Date
		case "expiration":
			reg.Expires = e.Date
		}
	}
	if r.SecureDNS != nil {
		reg.DNSSEC = r.SecureDNS.Signed
	}
	c.mu.Lock()
	c.rep.Reg = reg
	c.mu.Unlock()
	if t, err := time.Parse(time.RFC3339, reg.Expires); err == nil {
		day := t.Format(time.DateOnly)
		switch left := time.Until(t); {
		case left < 0:
			c.find("bad", "Срок регистрации домена вышел", "Продлите его у регистратора, иначе домен может купить кто угодно.", day)
		case left < 30*24*time.Hour:
			c.find("warn", "Регистрация домена скоро кончится", "Проверьте, что включено автопродление и карта у регистратора действует.", day)
		}
	}
	if reg.DNSSEC != nil {
		if *reg.DNSSEC {
			c.find("good", "Ответы DNS подписаны (DNSSEC)", "Подменить адрес сайта по дороге не получится.", "")
		} else {
			c.find("info", "Ответы DNS не подписаны (DNSSEC)", "Подпись защищает от подмены адреса сайта. Её включают у регистратора и у хостинга DNS.", "")
		}
	}
}

// vcardName достаёт имя (fn) из jCard: ["vcard",[["fn",{},"text","Имя"],…]].
func vcardName(raw json.RawMessage) string {
	var card []json.RawMessage
	var props [][]any
	if json.Unmarshal(raw, &card) != nil || len(card) < 2 || json.Unmarshal(card[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		if len(p) >= 4 && p[0] == "fn" {
			s, _ := p[3].(string)
			return s
		}
	}
	return ""
}

var errDomainHTTP = errors.New("сервис не ответил")

func getDomainJSON(ctx context.Context, u, accept string, v any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "PacketPulse")
	resp, err := rdapHTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, errDomainHTTP
	}
	return resp.StatusCode, json.NewDecoder(io.LimitReader(resp.Body, maxDomainBody)).Decode(v)
}

// ---------- сертификаты ----------

func (c *domainCheck) sites(ctx context.Context, domain string) {
	hosts := []string{domain}
	if org, _ := publicsuffix.EffectiveTLDPlusOne(domain); org == domain {
		hosts = append(hosts, "www."+domain)
	}
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Go(func() {
			ips, _ := domainResolver.LookupNetIP(ctx, "ip", fqdn(h))
			slices.SortStableFunc(ips, func(a, b netip.Addr) int { return a.Unmap().BitLen() - b.Unmap().BitLen() })
			ips = slices.DeleteFunc(ips, func(a netip.Addr) bool { return !publicAddr(a) })
			if len(ips) == 0 {
				return
			}
			sc := SiteCert{Host: h, State: "none"}
			for _, ip := range ips[:min(len(ips), 3)] {
				if got, ok := readSiteCert(ctx, netip.AddrPortFrom(ip.Unmap(), 443), h, nil); ok {
					sc = got
					break
				}
			}
			c.mu.Lock()
			c.rep.Certs = append(c.rep.Certs, sc)
			c.mu.Unlock()
			c.judgeCert(sc)
		})
	}
	wg.Wait()
}

func (c *domainCheck) judgeCert(sc SiteCert) {
	until := sc.Host + " · " + sc.To.Format(time.DateOnly)
	switch {
	case sc.State == "none":
		c.find("info", "Сайт не отвечает по HTTPS", "Порт 443 закрыт или на нём нет сертификата. Если сайта на домене нет, всё правильно.", sc.Host)
	case sc.State == "expired":
		c.find("bad", "Сертификат сайта просрочен", "Браузеры показывают посетителям предупреждение. Обновите сертификат и проверьте автопродление.", until)
	case sc.State == "name":
		c.find("bad", "Сертификат сайта выдан на другое имя", "Браузеры показывают посетителям предупреждение. Добавьте это имя в сертификат.", sc.Host)
	case sc.State == "untrusted":
		c.find("bad", "Сертификату сайта нельзя доверять", "Он подписан сам собой или неизвестным центром, либо сервер не прислал промежуточный сертификат.", sc.Host)
	case time.Until(sc.To) < 10*24*time.Hour:
		c.find("warn", "Сертификат сайта скоро кончится", "Обычно он обновляется сам заранее. Проверьте автопродление.", until)
	default:
		c.find("good", "Сертификат сайта в порядке", "Он выдан на это имя, действует, и браузеры ему доверяют.", until)
	}
	if sc.Version == "TLS 1.0" || sc.Version == "TLS 1.1" {
		c.find("warn", "Сайт работает на устаревшем шифровании", "Современные браузеры такой сайт не откроют. Включите на сервере TLS 1.2 и 1.3.", sc.Host+" · "+sc.Version)
	}
}

// readSiteCert подключается к сайту и читает его сертификат. Проверку при
// подключении отключаем, чтобы увидеть и плохой сертификат, и делаем её сами.
// Никаких данных в это соединение не отправляем.
func readSiteCert(ctx context.Context, at netip.AddrPort, host string, roots *x509.CertPool) (SiteCert, bool) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}
	conn, err := d.DialContext(ctx, "tcp", at.String())
	if err != nil {
		return SiteCert{}, false
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return SiteCert{}, false
	}
	leaf := st.PeerCertificates[0]
	sc := SiteCert{Host: host, Addr: at.Addr().String(), Issuer: clip(issuerName(leaf), 200), From: leaf.NotBefore, To: leaf.NotAfter,
		Version: tls.VersionName(st.Version), Names: []string{}, State: "ok"}
	for _, n := range leaf.DNSNames[:min(len(leaf.DNSNames), 100)] {
		sc.Names = append(sc.Names, clip(n, 253))
	}
	inter := x509.NewCertPool()
	for _, x := range st.PeerCertificates[1:] {
		inter.AddCert(x)
	}
	now := time.Now()
	switch _, err := leaf.Verify(x509.VerifyOptions{Intermediates: inter, Roots: roots}); {
	case now.After(leaf.NotAfter):
		sc.State = "expired"
	case leaf.VerifyHostname(host) != nil:
		sc.State = "name"
	case err != nil:
		sc.State = "untrusted"
	}
	return sc, true
}

func issuerName(x *x509.Certificate) string {
	if len(x.Issuer.Organization) > 0 {
		return strings.TrimSpace(x.Issuer.Organization[0] + " " + x.Issuer.CommonName)
	}
	return x.Issuer.CommonName
}

// certLog читает действующие сертификаты домена из публичных журналов
// (Certificate Transparency) через Cert Spotter.
func (c *domainCheck) certLog(ctx context.Context, domain string) {
	names, after, note := map[string]bool{}, "", ""
	var certs []LoggedCert
	for page := range maxCertPages {
		q := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names", "issuer"}}
		if after != "" {
			q.Set("after", after)
		}
		var list []struct {
			ID     string   `json:"id"`
			Names  []string `json:"dns_names"`
			Issuer struct {
				Friendly string `json:"friendly_name"`
				Name     string `json:"name"`
			} `json:"issuer"`
			From time.Time `json:"not_before"`
			To   time.Time `json:"not_after"`
		}
		code, err := getDomainJSON(ctx, certLogURL+"?"+q.Encode(), "application/json", &list)
		if err != nil {
			switch {
			case page > 0:
				note = "Показаны не все сертификаты: журнал ответил не полностью."
			case code == http.StatusTooManyRequests:
				note = "Журнал сертификатов просит подождать: без регистрации он отвечает несколько раз в час."
			default:
				note = "Журнал сертификатов не ответил. Так бывает у доменов с очень большим числом сертификатов."
			}
			break
		}
		if len(list) == 0 {
			break
		}
		for _, x := range list {
			lc := LoggedCert{Issuer: clip(cmp.Or(x.Issuer.Friendly, x.Issuer.Name), 200), From: x.From, To: x.To, Names: []string{}}
			for _, n := range x.Names {
				n = strings.ToLower(n)
				if n != domain && !strings.HasSuffix(n, "."+domain) || !reDomain.MatchString(strings.TrimPrefix(n, "*.")) {
					continue // в одном сертификате бывают и чужие домены
				}
				if len(lc.Names) < 100 {
					lc.Names = append(lc.Names, n)
				}
				if len(names) < maxDomainNames {
					names[n] = true
				}
			}
			certs = append(certs, lc)
		}
		if next := list[len(list)-1].ID; next == "" || next == after {
			break
		} else {
			after = next
		}
		if page == maxCertPages-1 && len(list) >= 100 {
			note = "Показаны не все сертификаты: их слишком много."
		}
	}
	slices.SortStableFunc(certs, func(a, b LoggedCert) int { return b.From.Compare(a.From) })
	if len(certs) > maxDomainCerts {
		certs, note = certs[:maxDomainCerts], "Показаны не все сертификаты: их слишком много."
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rep.LogNote = note
	c.rep.Log = append(c.rep.Log, certs...)
	for n := range names {
		c.rep.Names = append(c.rep.Names, n)
	}
	slices.Sort(c.rep.Names)
}

// ---------- защита почты ----------

const mailUnknown = "Сервер DNS не ответил на этот вопрос. Повторите проверку позже."

// txtWith возвращает записи TXT, которые начинаются с этой метки версии.
func txtWith(ctx context.Context, name, version string) ([]string, error) {
	all, err := domainResolver.LookupTXT(ctx, fqdn(name))
	if err != nil && !notFound(err) {
		return nil, err
	}
	var res []string
	for _, t := range all {
		if head := strings.TrimRight(strings.ToLower(t), " "); head == version || strings.HasPrefix(head, version+" ") || strings.HasPrefix(head, version+";") {
			res = append(res, t)
		}
	}
	return res, nil
}

func (c *domainCheck) spf(ctx context.Context, domain string, hasMX bool) {
	recs, err := txtWith(ctx, domain, "v=spf1")
	switch {
	case err != nil:
		c.find("info", "Не удалось проверить SPF", mailUnknown, "")
		return
	case len(recs) == 0 && hasMX:
		c.find("bad", "Нет записи SPF", "Она перечисляет серверы, которым можно слать письма от вашего домена. Без неё подделать отправителя проще, а ваши письма чаще попадают в спам. Готовую строку даёт ваша почтовая служба.", "")
		return
	case len(recs) == 0:
		c.find("warn", "Нет записи SPF", "Почты на домене нет, но слать письма от его имени могут мошенники. Запретите это записью TXT:", "v=spf1 -all")
		return
	case len(recs) > 1:
		c.mail("SPF", strings.Join(recs, "\n"))
		c.find("bad", "Записей SPF больше одной", "По правилам это ошибка, и получатели не учитывают ни одну. Соберите всё в одну запись.", "")
		return
	}
	c.mail("SPF", recs[0])
	switch spfAll(ctx, recs[0], 0) {
	case "+":
		c.find("bad", "SPF разрешает слать письма кому угодно", "В конце записи стоит «+all»: она никого не останавливает. Поставьте «-all» или «~all».", "")
	case "?", "none":
		c.find("warn", "SPF ничего не запрещает", "Запись не говорит, что делать с письмами с чужих серверов. Добавьте в конец «-all» или «~all».", "")
	case "-", "~":
		c.find("good", "SPF настроен", "Письма с чужих серверов получатели считают подозрительными.", "")
	default:
		c.find("info", "Не удалось проверить SPF", mailUnknown, "")
	}
	if n, ok := spfLookups(ctx, recs[0], map[string]bool{domain: true}); ok && n > maxSPFLookups {
		c.find("bad", "SPF требует слишком много запросов DNS", "Разрешено не больше 10, дальше получатели считают запись ошибочной. Уберите службы, которыми не пользуетесь.", "")
	}
}

// spfTerm делит слово записи: "~include:a.b/24" → "~", "include", "a.b".
func spfTerm(t string) (qual, name, arg string) {
	t, qual = strings.ToLower(t), "+"
	if t != "" && strings.Contains("+-~?", t[:1]) {
		qual, t = t[:1], t[1:]
	}
	i := strings.IndexAny(t, ":=/")
	if i < 0 {
		return qual, t, ""
	}
	arg, _, _ = strings.Cut(t[i+1:], "/")
	return qual, t[:i], arg
}

// spfAll говорит, что запись велит делать со всеми остальными серверами.
func spfAll(ctx context.Context, rec string, depth int) string {
	redirect := ""
	for _, t := range strings.Fields(rec)[1:] {
		switch qual, name, arg := spfTerm(t); name {
		case "all":
			return qual
		case "redirect":
			redirect = arg
		}
	}
	if redirect == "" {
		return "none"
	}
	if depth >= 5 || !reDomain.MatchString(redirect) {
		return "unknown"
	}
	recs, err := txtWith(ctx, redirect, "v=spf1")
	if err != nil || len(recs) != 1 {
		return "unknown"
	}
	return spfAll(ctx, recs[0], depth+1)
}

// spfLookups считает запросы DNS, которые сделает получатель письма.
// false: узнать не удалось.
func spfLookups(ctx context.Context, rec string, seen map[string]bool) (int, bool) {
	n := 0
	for _, t := range strings.Fields(rec)[1:] {
		_, name, arg := spfTerm(t)
		switch name {
		case "a", "mx", "ptr", "exists":
			n++
		case "include", "redirect":
			n++
			if seen[arg] || !reDomain.MatchString(arg) {
				continue
			}
			if len(seen) > 2*maxSPFLookups {
				return n, false
			}
			seen[arg] = true
			recs, err := txtWith(ctx, arg, "v=spf1")
			if err != nil {
				return n, false
			}
			if len(recs) == 1 {
				sub, ok := spfLookups(ctx, recs[0], seen)
				if n += sub; !ok {
					return n, false
				}
			}
		}
	}
	return n, true
}

// mailTags разбирает "v=DMARC1; p=none; rua=…".
func mailTags(rec string) map[string]string {
	res := map[string]string{}
	for _, part := range strings.Split(rec, ";") {
		if k, v, ok := strings.Cut(part, "="); ok {
			k = strings.ToLower(strings.TrimSpace(k))
			if _, dup := res[k]; !dup {
				res[k] = strings.TrimSpace(v)
			}
		}
	}
	return res
}

func (c *domainCheck) dmarc(ctx context.Context, domain, org string) {
	from := domain
	recs, err := txtWith(ctx, "_dmarc."+domain, "v=dmarc1")
	if err == nil && len(recs) == 0 && org != domain {
		from = org
		recs, err = txtWith(ctx, "_dmarc."+org, "v=dmarc1")
	}
	switch {
	case err != nil:
		c.find("info", "Не удалось проверить DMARC", mailUnknown, "")
		return
	case len(recs) == 0:
		c.find("bad", "Нет записи DMARC", "Она говорит получателям, что делать с поддельными письмами от вашего домена. Начните с наблюдения, добавьте запись TXT для _dmarc:", "v=DMARC1; p=none")
		return
	case len(recs) > 1:
		c.mail("DMARC", strings.Join(recs, "\n"))
		c.find("bad", "Записей DMARC больше одной", "По правилам получатели не учитывают ни одну. Оставьте одну запись.", "")
		return
	}
	c.mail("DMARC", recs[0])
	tags := mailTags(recs[0])
	policy := strings.ToLower(tags["p"])
	if sp := strings.ToLower(tags["sp"]); from != domain && sp != "" {
		policy = sp
	}
	switch policy {
	case "reject", "quarantine":
		c.find("good", "DMARC защищает от поддельных писем", "Получатели отклоняют такие письма или кладут их в спам.", "p="+policy)
	case "none":
		c.find("warn", "DMARC только наблюдает", "Поддельные письма всё равно доходят. Когда убедитесь, что ваши письма проходят проверку, поставьте p=quarantine, а потом p=reject.", "p=none")
	default:
		c.find("bad", "В записи DMARC ошибка", "В ней нет понятного правила p=none, p=quarantine или p=reject, и получатели её не учитывают.", "")
	}
	if tags["rua"] == "" {
		c.find("info", "Отчёты DMARC никуда не приходят", "Добавьте rua=mailto: со своим адресом, и почтовые службы будут присылать отчёты, кто шлёт письма от вашего домена.", "")
	}
}

func (c *domainCheck) dkim(ctx context.Context, domain, selector string, hasMX bool) {
	list := dkimSelectors
	if selector != "" {
		list = append([]string{selector}, list...)
	}
	recs := make([]string, len(list))
	var failed bool
	var mu sync.Mutex
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, s := range list {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			all, err := domainResolver.LookupTXT(ctx, fqdn(s+"._domainkey."+domain))
			if err != nil && !notFound(err) {
				mu.Lock()
				failed = true
				mu.Unlock()
			}
			for _, t := range all {
				if _, ok := dkimBits(t); ok {
					recs[i] = t
				}
			}
		})
	}
	wg.Wait()
	found, weak := []string{}, []string{}
	for i, rec := range recs {
		if rec == "" || slices.Contains(found, list[i]) {
			continue
		}
		found = append(found, list[i])
		bits, _ := dkimBits(rec)
		if bits > 0 && bits < 2048 {
			weak = append(weak, list[i]+": "+strconv.Itoa(bits))
		}
		c.mail("DKIM", list[i]+": "+rec)
	}
	switch {
	case len(weak) > 0:
		c.find("warn", "Ключ DKIM короткий", "Сейчас рекомендуют ключ RSA от 2048 бит. Выпустите новый в настройках почтовой службы.", strings.Join(weak, ", "))
	case len(found) > 0:
		c.find("good", "Письма подписаны (DKIM)", "Получатель может проверить, что письмо от вас и его не изменили.", strings.Join(found, ", "))
	case failed:
		c.find("info", "Не удалось проверить DKIM", mailUnknown, "")
	case hasMX:
		c.find("info", "Подпись DKIM не найдена", "Агент проверил только известные имена ключей. Своё имя (селектор) есть в настройках почтовой службы или в заголовке письма DKIM-Signature после s=. Впишите его и повторите.", "")
	}
}

// dkimBits узнаёт длину ключа RSA. 0 — другой вид ключа, false — не запись DKIM
// или ключ отозван (пустой p=).
func dkimBits(rec string) (int, bool) {
	t := mailTags(rec)
	if v, ok := t["v"]; ok && !strings.EqualFold(v, "DKIM1") {
		return 0, false
	}
	key, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(t["p"]), ""))
	if err != nil || len(key) < 32 {
		return 0, false
	}
	if pub, err := x509.ParsePKIXPublicKey(key); err == nil {
		if r, ok := pub.(*rsa.PublicKey); ok {
			return r.N.BitLen(), true
		}
	}
	if r, err := x509.ParsePKCS1PublicKey(key); err == nil {
		return r.N.BitLen(), true
	}
	return 0, true
}

func (c *domainCheck) mailTLS(ctx context.Context, domain string, hasMX bool) {
	if !hasMX {
		return
	}
	recs, err := txtWith(ctx, "_mta-sts."+domain, "v=stsv1")
	if err != nil {
		return
	}
	if len(recs) == 1 {
		c.mail("MTA-STS", recs[0])
		c.find("good", "Почта к вам идёт только с шифрованием (MTA-STS)", "Другие почтовые серверы не отправят письмо открытым текстом.", "")
		return
	}
	c.find("info", "Шифрование входящей почты не обязательно (MTA-STS)", "Обычно письма и так идут с шифрованием, но его можно отключить по дороге. MTA-STS это запрещает.", "")
}
