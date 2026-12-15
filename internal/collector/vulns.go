package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Поиск известных уязвимостей. По ответам сервисов агент узнаёт программу и
// версию и спрашивает о ней базу NVD (Национальный институт стандартов США).
// В запросе только название и версия программы или модель устройства: ни
// адресов, ни имён. Сама уязвимость на устройстве не проверяется, поэтому
// совпадение версии означает «возможно уязвимо».

// Product это программа, которую сервис назвал в ответе.
type Product struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	CPE     string `json:"cpe"`              // имя в базе NVD
	Distro  bool   `json:"distro,omitempty"` // сборка Debian, Ubuntu и т. п.: исправления могли добавить без смены версии
}

// Vuln это запись из базы уязвимостей.
type Vuln struct {
	ID        string  `json:"id"`
	Score     float64 `json:"score"`    // CVSS от 0 до 10, 0: оценки ещё нет
	Severity  string  `json:"severity"` // critical, high, medium, low или ""
	Desc      string  `json:"desc"`
	Published string  `json:"published"`
	Exploited bool    `json:"exploited,omitempty"` // по данным CISA уже используют в атаках
	Product   string  `json:"product"`             // у какой программы или модели нашли
	Port      int     `json:"port,omitempty"`
	ByModel   bool    `json:"byModel,omitempty"` // нашли по модели, версию прошивки не сверяли
	Similar   bool    `json:"similar,omitempty"` // запись о похожих устройствах этой марки
}

// VulnCheck это программа или модель, которую сверили с базой.
type VulnCheck struct {
	Name    string `json:"name"`
	Port    int    `json:"port,omitempty"`
	Count   int    `json:"count"`
	Distro  bool   `json:"distro,omitempty"`
	ByModel bool   `json:"byModel,omitempty"`
	Similar bool   `json:"similar,omitempty"`
}

// VulnScan это результат сверки устройства с базой.
type VulnScan struct {
	At      time.Time   `json:"at"`
	Checked []VulnCheck `json:"checked"`
	Vulns   []Vuln      `json:"vulns"`
	Error   string      `json:"error,omitempty"` // не всё удалось проверить
}

// ---------- распознавание программ ----------

var productRules = []struct {
	re        *regexp.Regexp // группа 1: версия, группа 2 (если есть): патч
	name, cpe string
}{
	{regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+(?:\.\d+)+)(p\d+)?`), "OpenSSH", "openbsd:openssh"},
	{regexp.MustCompile(`(?i)dropbear_v?(\d+\.\d+(?:\.\d+)?)`), "Dropbear SSH", "dropbear_ssh_project:dropbear_ssh"},
	{regexp.MustCompile(`(?i)dnsmasq-(\d+\.\d+)`), "dnsmasq", "thekelleys:dnsmasq"},
	{regexp.MustCompile(`(?i)miniupnpd/(\d+(?:\.\d+)+)`), "MiniUPnPd", "miniupnp_project:miniupnpd"},
	{regexp.MustCompile(`(?i)lighttpd/(\d+(?:\.\d+)+)`), "lighttpd", "lighttpd:lighttpd"},
	{regexp.MustCompile(`(?i)nginx/(\d+(?:\.\d+)+)`), "nginx", "f5:nginx"},
	{regexp.MustCompile(`Apache/(\d+(?:\.\d+)+)`), "Apache", "apache:http_server"},
	{regexp.MustCompile(`Microsoft-IIS/(\d+\.\d+)`), "Microsoft IIS", "microsoft:internet_information_services"},
	{regexp.MustCompile(`PHP/(\d+(?:\.\d+)+)`), "PHP", "php:php"},
	{regexp.MustCompile(`OpenSSL/(\d+(?:\.\d+)+[a-z]*)`), "OpenSSL", "openssl:openssl"},
	{regexp.MustCompile(`Jetty\((\d+(?:\.\d+){2})`), "Jetty", "eclipse:jetty"},
	{regexp.MustCompile(`(?i)Boa/(\d+(?:\.\d+)+)`), "Boa", "boa:boa"},
	{regexp.MustCompile(`(?i)mini_httpd/(\d+\.\d+)`), "mini_httpd", "acme:mini_httpd"},
	{regexp.MustCompile(`CUPS/(\d+(?:\.\d+)+)`), "CUPS", "openprinting:cups"},
	{regexp.MustCompile(`(?i)vsFTPd (\d+(?:\.\d+)+)`), "vsftpd", "vsftpd_project:vsftpd"},
	{regexp.MustCompile(`ProFTPD (\d+(?:\.\d+)+)`), "ProFTPD", "proftpd:proftpd"},
	{regexp.MustCompile(`Exim (\d+(?:\.\d+)+)`), "Exim", "exim:exim"},
	{regexp.MustCompile(`(\d+\.\d+\.\d+)-MariaDB`), "MariaDB", "mariadb:mariadb"},
}

var reDistro = regexp.MustCompile(`(?i)debian|ubuntu|raspbian|\+deb\d|centos|red hat|fedora|freebsd|alpine`)

func findProducts(text string) []Product {
	var res []Product
	for _, r := range productRules {
		m := r.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		p := Product{Name: r.name, Version: m[1], Distro: reDistro.MatchString(text)}
		update := "*"
		if len(m) > 2 && m[2] != "" {
			p.Version += m[2]
			update = m[2]
		}
		p.CPE = "cpe:2.3:a:" + r.cpe + ":" + m[1] + ":" + update + ":*:*:*:*:*:*"
		res = append(res, p)
	}
	return res
}

var (
	reModelChars = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._/-]{3,39}$`)
	reModelMix   = regexp.MustCompile(`[A-Za-z].*\d|\d.*[A-Za-z]`)
)

// searchableModel: модель достаточно особенная, чтобы искать по ней
// («Archer C7», а не «Router»). Её прислал сосед по сети, отсюда и строгость.
func searchableModel(m string) bool { return reModelChars.MatchString(m) && reModelMix.MatchString(m) }

// ---------- запросы к NVD ----------

const (
	nvdGap      = 6500 * time.Millisecond // без ключа NVD разрешает 5 запросов за 30 секунд
	vulnTTL     = 24 * time.Hour
	maxVulnDesc = 500
)

type nvdClient struct {
	url  string
	gap  time.Duration
	mu   sync.Mutex // один запрос за раз
	last time.Time
}

var nvd = &nvdClient{url: "https://services.nvd.nist.gov/rest/json/cves/2.0", gap: nvdGap}

var nvdHTTP = &http.Client{Timeout: 45 * time.Second}

// find возвращает записи по запросу: свежие из кеша в базе, иначе от NVD.
func (n *nvdClient) find(ctx context.Context, st *store.Store, query string) ([]Vuln, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var res []Vuln
	if st != nil {
		if b, at, ok := st.VulnCache(query); ok && time.Since(at) < vulnTTL && json.Unmarshal(b, &res) == nil {
			return res, nil
		}
	}
	select {
	case <-time.After(time.Until(n.last.Add(n.gap))):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { n.last = time.Now() }()
	req, err := http.NewRequestWithContext(ctx, "GET", n.url+"?"+query, nil)
	if err != nil {
		return nil, err
	}
	resp, err := nvdHTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("база уязвимостей NVD недоступна, проверьте интернет")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return nil, errors.New("база уязвимостей NVD перегружена, попробуйте через минуту")
	default:
		return nil, fmt.Errorf("база уязвимостей NVD ответила кодом %d", resp.StatusCode)
	}
	if res, err = parseNVD(io.LimitReader(resp.Body, 64<<20)); err != nil {
		return nil, errors.New("не удалось разобрать ответ базы уязвимостей NVD")
	}
	if st != nil {
		if b, err := json.Marshal(res); err == nil {
			logErr("кеш уязвимостей", st.SaveVulnCache(query, b, time.Now()))
		}
	}
	return res, nil
}

type nvdMetric struct {
	Type         string `json:"type"`
	BaseSeverity string `json:"baseSeverity"` // у CVSS 2 лежит здесь
	Data         struct {
		Score    float64 `json:"baseScore"`
		Severity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

var reCVE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func parseNVD(r io.Reader) ([]Vuln, error) {
	var d struct {
		Vulnerabilities *[]struct {
			CVE struct {
				ID           string `json:"id"`
				Published    string `json:"published"`
				Status       string `json:"vulnStatus"`
				Exploited    string `json:"cisaExploitAdd"`
				Descriptions []struct{ Lang, Value string }
				Tags         []struct{ Tags []string } `json:"cveTags"`
				Metrics      struct {
					V40 []nvdMetric `json:"cvssMetricV40"`
					V31 []nvdMetric `json:"cvssMetricV31"`
					V30 []nvdMetric `json:"cvssMetricV30"`
					V2  []nvdMetric `json:"cvssMetricV2"`
				}
			}
		}
	}
	if err := json.NewDecoder(r).Decode(&d); err != nil {
		return nil, err
	}
	if d.Vulnerabilities == nil {
		return nil, errors.New("нет списка уязвимостей")
	}
	res := []Vuln{}
next:
	for _, x := range *d.Vulnerabilities {
		c := x.CVE
		if !reCVE.MatchString(c.ID) || c.Status == "Rejected" {
			continue
		}
		for _, t := range c.Tags {
			if slices.Contains(t.Tags, "disputed") {
				continue next // разработчик не согласен, что это уязвимость
			}
		}
		v := Vuln{ID: c.ID, Exploited: c.Exploited != ""}
		v.Published, _, _ = strings.Cut(c.Published, "T")
		for _, s := range c.Descriptions {
			if s.Lang == "en" {
				v.Desc = strings.Join(strings.Fields(s.Value), " ")
				if r := []rune(v.Desc); len(r) > maxVulnDesc {
					v.Desc = string(r[:maxVulnDesc]) + "…"
				}
			}
		}
		for _, ms := range [][]nvdMetric{c.Metrics.V31, c.Metrics.V40, c.Metrics.V30, c.Metrics.V2} {
			if len(ms) == 0 {
				continue
			}
			m := ms[0]
			if i := slices.IndexFunc(ms, func(m nvdMetric) bool { return m.Type == "Primary" }); i >= 0 {
				m = ms[i]
			}
			v.Score, v.Severity = m.Data.Score, strings.ToLower(m.Data.Severity+m.BaseSeverity)
			break
		}
		if v.Severity == "none" {
			v.Severity = ""
		}
		res = append(res, v)
	}
	return res, nil
}

// vulnTarget это всё, что можно сверить с базой.
type vulnTarget struct {
	ports []OpenPort
	about *DeviceAbout // nil: устройство о себе не рассказало
	model string
	typ   string // тип из паспорта или заданный вручную
	brand string
}

// checkVulns сверяет с базой программы на открытых портах и модель устройства.
// Ошибка одного запроса не отменяет остальные: она попадает в Error.
func checkVulns(ctx context.Context, n *nvdClient, st *store.Store, t vulnTarget, done func(i, total int)) (*VulnScan, error) {
	type ask struct {
		VulnCheck
		query string
	}
	var asks []ask
	ports := t.ports
	if t.about != nil {
		ports = append(slices.Clone(ports), OpenPort{Port: airplayPort, Products: t.about.Products})
	}
	for _, p := range ports {
		for _, pr := range p.Products {
			q := url.Values{"cpeName": {pr.CPE}}.Encode() + "&isVulnerable"
			if !slices.ContainsFunc(asks, func(a ask) bool { return a.query == q }) { // одна программа на нескольких портах
				asks = append(asks, ask{VulnCheck{Name: pr.Name + " " + pr.Version, Port: p.Port, Distro: pr.Distro}, q})
			}
		}
	}
	phrase := func(s string, similar bool) {
		asks = append(asks, ask{VulnCheck{Name: s, ByModel: true, Similar: similar}, url.Values{"keywordSearch": {s}}.Encode() + "&keywordExactMatch"})
	}
	for _, m := range modelQueries(t.model) {
		phrase(m, false)
	}
	if t.about != nil {
		if m := reSamsungFW.FindStringSubmatch(t.about.Firmware); m != nil {
			phrase(m[1], false)
		}
	}
	if t.typ == "tv" && t.brand != "" { // о телевизорах часто пишут без точной модели
		phrase(t.brand+" Smart TV", true)
		phrase(t.brand+" TV", true)
	}
	res := &VulnScan{Checked: []VulnCheck{}, Vulns: []Vuln{}}
	seen := map[string]bool{}
	for i, a := range asks {
		done(i, len(asks))
		found, err := n.find(ctx, st, a.query)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			res.Error = err.Error()
			continue
		}
		a.Count = len(found)
		res.Checked = append(res.Checked, a.VulnCheck)
		for _, v := range found {
			if seen[v.ID] {
				continue
			}
			seen[v.ID] = true
			v.Product, v.Port, v.ByModel, v.Similar = a.Name, a.Port, a.ByModel, a.Similar
			res.Vulns = append(res.Vulns, v)
		}
	}
	// Сверху то, что опаснее: совпавшие по версии, уже применяемые, с высокой оценкой.
	slices.SortStableFunc(res.Vulns, func(a, b Vuln) int {
		for _, c := range []int{boolCmp(b.ByModel, a.ByModel), boolCmp(b.Similar, a.Similar), boolCmp(a.Exploited, b.Exploited)} {
			if c != 0 {
				return c
			}
		}
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(b.Published, a.Published)
	})
	res.At = time.Now()
	return res, nil
}

// boolCmp ставит вперёд того, у кого true.
func boolCmp(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}
