package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// IPInfo это сведения о том, кому принадлежит IP-адрес.
// Источники: RDAP (официальные реестры ARIN/RIPE/APNIC/LACNIC/AFRINIC),
// Team Cymru (номер и имя автономной системы) и обратный DNS.
type IPInfo struct {
	IP        string   `json:"ip"`
	Scope     string   `json:"scope"`
	Note      string   `json:"note,omitempty"`
	Hostnames []string `json:"hostnames"`

	// Автономная система (кто анонсирует адрес в интернет)
	ASN       string `json:"asn,omitempty"`
	ASName    string `json:"asName,omitempty"`
	BGPPrefix string `json:"bgpPrefix,omitempty"`
	ASCountry string `json:"asCountry,omitempty"`
	Registry  string `json:"registry,omitempty"`

	// RDAP: сеть и владелец
	NetName     string    `json:"netName,omitempty"`
	NetHandle   string    `json:"netHandle,omitempty"`
	Range       string    `json:"range,omitempty"`
	CIDR        []string  `json:"cidr,omitempty"`
	NetType     string    `json:"netType,omitempty"`
	Country     string    `json:"country,omitempty"`
	Registered  string    `json:"registered,omitempty"`
	LastChanged string    `json:"lastChanged,omitempty"`
	Status      []string  `json:"status,omitempty"`
	Remarks     []string  `json:"remarks,omitempty"`
	WhoisServer string    `json:"whoisServer,omitempty"`
	Contacts    []Contact `json:"contacts,omitempty"`
	RDAPURL     string    `json:"rdapUrl,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// Contact это организация или контакт из реестра.
type Contact struct {
	Name    string   `json:"name"`
	Org     string   `json:"org,omitempty"`
	Roles   []string `json:"roles"`
	Handle  string   `json:"handle,omitempty"`
	Address string   `json:"address,omitempty"`
	Email   []string `json:"email,omitempty"`
	Phone   []string `json:"phone,omitempty"`
}

type ipCacheEntry struct {
	info IPInfo
	at   time.Time
}

var (
	ipCacheMu sync.Mutex
	ipCache   = map[string]ipCacheEntry{}
	rdapHTTP  = &http.Client{Timeout: 12 * time.Second}
)

// LookupIP собирает сведения об адресе. Результат кешируется на сутки.
func LookupIP(ipStr string) IPInfo {
	ipStr = stripZone(strings.Trim(ipStr, "[]"))
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return IPInfo{IP: ipStr, Error: "это не IP-адрес"}
	}
	ipStr = addr.String()

	ipCacheMu.Lock()
	if e, ok := ipCache[ipStr]; ok && time.Since(e.at) < 24*time.Hour {
		ipCacheMu.Unlock()
		return e.info
	}
	ipCacheMu.Unlock()

	info := IPInfo{IP: ipStr, Scope: scopeOf(ipStr), Hostnames: []string{}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if names, err := net.DefaultResolver.LookupAddr(ctx, ipStr); err == nil {
		for _, n := range names {
			info.Hostnames = append(info.Hostnames, strings.TrimSuffix(n, "."))
		}
	}

	switch info.Scope {
	case "local":
		info.Note = "Адрес этого компьютера (loopback). Пакеты никуда не уходят."
	case "lan":
		info.Note = "Адрес из локальной сети (частный диапазон). Он не зарегистрирован в интернет-реестрах: это устройство в вашей сети или сеть провайдера."
	case "multicast":
		info.Note = "Групповой (multicast) адрес: пакеты получают сразу несколько устройств в локальной сети."
	case "internet":
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); lookupCymru(ctx, addr, &info) }()
		var rdapErr error
		go func() { defer wg.Done(); rdapErr = lookupRDAP(ctx, ipStr, &info) }()
		wg.Wait()
		if rdapErr != nil {
			info.Error = "RDAP: " + rdapErr.Error()
		}
	}

	if info.Error == "" {
		ipCacheMu.Lock()
		ipCache[ipStr] = ipCacheEntry{info, time.Now()}
		ipCacheMu.Unlock()
	}
	return info
}

// lookupCymru узнаёт автономную систему через DNS-сервис Team Cymru.
func lookupCymru(ctx context.Context, addr netip.Addr, info *IPInfo) {
	var q string
	if addr.Is4() {
		b := addr.As4()
		q = fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	} else {
		b := addr.As16()
		h := fmt.Sprintf("%x", b[:])
		var parts []string
		for i := len(h) - 1; i >= 0; i-- {
			parts = append(parts, string(h[i]))
		}
		q = strings.Join(parts, ".") + ".origin6.asn.cymru.com"
	}
	txt, err := net.DefaultResolver.LookupTXT(ctx, q)
	if err != nil || len(txt) == 0 {
		return
	}
	// "15169 | 142.250.0.0/15 | US | arin | 2012-05-24"
	f := splitPipes(txt[0])
	if len(f) >= 4 {
		info.ASN = strings.Fields(f[0])[0]
		info.BGPPrefix, info.ASCountry, info.Registry = f[1], f[2], strings.ToUpper(f[3])
	}
	if info.ASN != "" {
		if txt, err := net.DefaultResolver.LookupTXT(ctx, "AS"+info.ASN+".asn.cymru.com"); err == nil && len(txt) > 0 {
			// "15169 | US | arin | 2000-03-30 | GOOGLE, US"
			if f := splitPipes(txt[0]); len(f) >= 5 {
				info.ASName = f[4]
			}
		}
	}
}

func splitPipes(s string) []string {
	parts := strings.Split(s, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

type rdapEntity struct {
	Handle   string          `json:"handle"`
	Roles    []string        `json:"roles"`
	VCard    json.RawMessage `json:"vcardArray"`
	Entities []rdapEntity    `json:"entities"`
}

type rdapIP struct {
	Handle       string   `json:"handle"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Country      string   `json:"country"`
	StartAddress string   `json:"startAddress"`
	EndAddress   string   `json:"endAddress"`
	Port43       string   `json:"port43"`
	Status       []string `json:"status"`
	CIDRs        []struct {
		V4 string `json:"v4prefix"`
		V6 string `json:"v6prefix"`
		L  int    `json:"length"`
	} `json:"cidr0_cidrs"`
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Remarks []struct {
		Title       string   `json:"title"`
		Description []string `json:"description"`
	} `json:"remarks"`
	Entities []rdapEntity `json:"entities"`
}

func lookupRDAP(ctx context.Context, ip string, info *IPInfo) error {
	url := "https://rdap.org/ip/" + ip
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("Accept", "application/rdap+json")
	resp, err := rdapHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("ответ %s", resp.Status)
	}
	info.RDAPURL = resp.Request.URL.String()
	var r rdapIP
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return err
	}
	info.NetName, info.NetHandle, info.NetType, info.Country = r.Name, r.Handle, r.Type, r.Country
	info.WhoisServer, info.Status = r.Port43, r.Status
	if r.StartAddress != "" {
		info.Range = r.StartAddress + " – " + r.EndAddress
	}
	for _, c := range r.CIDRs {
		p := c.V4
		if p == "" {
			p = c.V6
		}
		info.CIDR = append(info.CIDR, fmt.Sprintf("%s/%d", p, c.L))
	}
	for _, e := range r.Events {
		switch e.Action {
		case "registration":
			info.Registered = e.Date
		case "last changed":
			info.LastChanged = e.Date
		}
	}
	for _, rm := range r.Remarks {
		for _, d := range rm.Description {
			// Сертификаты и длинные служебные блоки не показываем.
			if d = strings.TrimSpace(d); d != "" && len(d) < 300 && !strings.Contains(d, "-----BEGIN") {
				info.Remarks = append(info.Remarks, d)
			}
		}
	}
	var walk func([]rdapEntity)
	walk = func(es []rdapEntity) {
		for _, e := range es {
			c := parseVCard(e.VCard)
			c.Handle, c.Roles = e.Handle, e.Roles
			if c.Name != "" || c.Org != "" {
				info.Contacts = append(info.Contacts, c)
			}
			walk(e.Entities)
		}
	}
	walk(r.Entities)
	return nil
}

// parseVCard разбирает jCard: ["vcard", [["fn", {}, "text", "Google LLC"], ...]]
func parseVCard(raw json.RawMessage) Contact {
	var c Contact
	var top []json.RawMessage
	if json.Unmarshal(raw, &top) != nil || len(top) < 2 {
		return c
	}
	var props [][]json.RawMessage
	if json.Unmarshal(top[1], &props) != nil {
		return c
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var name string
		json.Unmarshal(p[0], &name)
		var val string
		json.Unmarshal(p[3], &val)
		switch name {
		case "fn":
			c.Name = val
		case "org":
			c.Org = val
		case "email":
			c.Email = append(c.Email, val)
		case "tel":
			c.Phone = append(c.Phone, strings.TrimPrefix(val, "tel:"))
		case "adr":
			var params struct {
				Label string `json:"label"`
			}
			json.Unmarshal(p[1], &params)
			if params.Label != "" {
				c.Address = strings.ReplaceAll(params.Label, "\n", ", ")
			} else {
				var parts []string
				if json.Unmarshal(p[3], &parts) == nil {
					var nz []string
					for _, s := range parts {
						if s != "" {
							nz = append(nz, s)
						}
					}
					c.Address = strings.Join(nz, ", ")
				}
			}
		}
	}
	return c
}

// stripZone убирает зону из IPv6-адреса: "fe80::1%en0" -> "fe80::1".
func stripZone(s string) string {
	if i := strings.IndexByte(s, '%'); i >= 0 {
		return s[:i]
	}
	return s
}
