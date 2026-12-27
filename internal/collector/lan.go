package collector

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Device это устройство в локальной сети (из ARP-таблицы).
type Device struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Interface string `json:"interface"`
	Hostname  string `json:"hostname"`
	Vendor    string `json:"vendor"`
	RandomMAC bool   `json:"randomMac"` // частный (случайный) MAC, производителя не узнать
	IsRouter  bool   `json:"isRouter"`
	IsSelf    bool   `json:"isSelf"`
	Permanent bool   `json:"permanent"`
	Expire    string `json:"expire,omitempty"`

	Custom      string       `json:"custom,omitempty"`      // имя, которое дал пользователь
	CustomModel string       `json:"customModel,omitempty"` // модель, которую вписал пользователь
	Name        string       `json:"name,omitempty"`        // имя из mDNS (iPhone-Ivan.local)
	Mark        string       `json:"mark,omitempty"`        // пометка пользователя: trusted или blocked
	Online      bool         `json:"online"`                // есть в ARP-таблице или был слышен недавно
	New         bool         `json:"new"`                   // появилось недавно
	FirstSeen   time.Time    `json:"firstSeen"`             // когда агент увидел впервые
	LastSeen    time.Time    `json:"lastSeen"`              // когда видели последний раз
	Sources     []string     `json:"sources,omitempty"`     // arp, scan, capture, mdns
	Traffic     *DevTraffic  `json:"traffic,omitempty"`     // обмен пакетами с Mac (агент под sudo)
	FP          *Fingerprint `json:"fp,omitempty"`          // паспорт: тип, ОС, сервисы, имена
	Check       *CheckBrief  `json:"check,omitempty"`       // итог проверки портов и уязвимостей
	Camera      *CameraHint  `json:"camera,omitempty"`      // похоже на камеру: за что пометили
}

// LANInfo это устройства в сети.
type LANInfo struct {
	Supported bool     `json:"supported"`
	Interface string   `json:"interface"`
	Subnet    string   `json:"subnet"`
	Devices   []Device `json:"devices"`
	Error     string   `json:"error,omitempty"`

	Scanning  bool       `json:"scanning"`           // идёт поиск устройств
	ScanNet   string     `json:"scanNet,omitempty"`  // какую сеть опрашиваем
	ScanTotal int        `json:"scanTotal"`          // адресов в поиске
	ScanSent  int        `json:"scanSent"`           // уже опрошено
	LastScan  *time.Time `json:"lastScan,omitempty"` // когда закончился последний поиск
	Passive   bool       `json:"passive"`            // агент слушает сеть (sudo): ARP и mDNS
	Online    int        `json:"online"`             // сколько устройств в сети сейчас

	AutoCheckCan bool `json:"autoCheckCan"` // в этой сети можно включить автопроверку
	AutoCheck    bool `json:"autoCheck"`    // она включена
}

// RouterInfo это сведения о роутере (шлюзе по умолчанию).
type RouterInfo struct {
	Supported  bool      `json:"supported"`
	IP         string    `json:"ip"`
	MAC        string    `json:"mac"`
	Vendor     string    `json:"vendor"`
	RandomMAC  bool      `json:"randomMac"`
	Hostname   string    `json:"hostname"`
	Interface  string    `json:"interface"`
	Port       string    `json:"port"` // Wi-Fi / Ethernet
	SubnetMask string    `json:"subnetMask"`
	DHCPServer string    `json:"dhcpServer"`
	DNS        []string  `json:"dns"`
	PingSent   int       `json:"pingSent"`
	PingRecv   int       `json:"pingRecv"`
	PingMin    float64   `json:"pingMin"`
	PingAvg    float64   `json:"pingAvg"`
	PingMax    float64   `json:"pingMax"`
	OpenPorts  []PortChk `json:"openPorts"`
	WebURL     string    `json:"webUrl,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// PortChk это результат проверки порта на роутере.
type PortChk struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Open    bool   `json:"open"`
}

// Hop это один шаг маршрута до интернета.
type Hop struct {
	N      int     `json:"n"`
	IP     string  `json:"ip"`
	RTTms  float64 `json:"rttMs"`
	Scope  string  `json:"scope"`
	ASN    string  `json:"asn,omitempty"`
	ASName string  `json:"asName,omitempty"`
	Host   string  `json:"host,omitempty"`
}

// ISPInfo это сведения о провайдере.
type ISPInfo struct {
	Supported bool      `json:"supported"`
	PublicIP  string    `json:"publicIp"`
	PublicIP6 string    `json:"publicIp6,omitempty"`
	IP        IPInfo    `json:"ip"`
	Hops      []Hop     `json:"hops"`
	UpdatedAt time.Time `json:"updatedAt"`
	Error     string    `json:"error,omitempty"`
}

// ---------- производитель по MAC ----------

var (
	vendorMu      sync.Mutex
	vendorCache   = map[string]string{} // OUI -> производитель ("" = не найден)
	vendorPending = map[string]bool{}
	vendorRetry   = map[string]time.Time{} // сервис не ответил: когда спросить ещё раз
	vendorQueue   = make(chan string, 256)
	vendorOnce    sync.Once
)

// isRandomMAC: второй бит первого байта = локально назначенный адрес.
// Так делают iPhone, Android и macOS для приватности.
func isRandomMAC(mac string) bool {
	hw, err := net.ParseMAC(normMAC(mac))
	return err == nil && len(hw) > 0 && hw[0]&0x02 != 0
}

// normMAC превращает "1:0:5e:0:0:fb" в "01:00:5e:00:00:fb".
func normMAC(mac string) string {
	parts := strings.Split(mac, ":")
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.ToLower(strings.Join(parts, ":"))
}

// vendorOf возвращает производителя из кеша, а если его нет,
// ставит запрос в очередь. Наружу уходят только первые байты MAC (OUI).
func vendorOf(mac string) string {
	mac = normMAC(mac)
	if len(mac) < 8 || isRandomMAC(mac) {
		return ""
	}
	oui := mac[:8]
	vendorMu.Lock()
	defer vendorMu.Unlock()
	if v, ok := vendorCache[oui]; ok {
		if v == "IEEE Registration Authority" && len(mac) >= 11 {
			// Малые блоки MA-M/MA-S: нужен более длинный префикс.
			if v2, ok := vendorCache[mac[:11]]; ok {
				return v2
			}
			enqueueVendor(mac[:11])
			return ""
		}
		return v
	}
	enqueueVendor(oui)
	return ""
}

// enqueueVendor ставит запрос в очередь. Вызывать под vendorMu.
func enqueueVendor(prefix string) {
	if vendorPending[prefix] || time.Now().Before(vendorRetry[prefix]) {
		return
	}
	vendorOnce.Do(func() { go vendorWorker() })
	select {
	case vendorQueue <- prefix:
		vendorPending[prefix] = true
	default:
	}
}

// vendorWorker спрашивает api.macvendors.com не чаще раза в секунду (их лимит).
func vendorWorker() {
	client := &http.Client{Timeout: 6 * time.Second}
	for prefix := range vendorQueue {
		name, known := "", false
		if resp, err := client.Get("https://api.macvendors.com/" + prefix); err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			if resp.StatusCode == 200 {
				name = strings.TrimSpace(string(b))
			}
			known = resp.StatusCode == 200 || resp.StatusCode == 404 // 404: такого производителя нет
		}
		vendorMu.Lock()
		if known {
			vendorCache[prefix] = name
		} else {
			vendorRetry[prefix] = time.Now().Add(10 * time.Minute)
		}
		delete(vendorPending, prefix)
		vendorMu.Unlock()
		time.Sleep(1100 * time.Millisecond)
	}
}

// ---------- провайдер ----------

var (
	ispMu    sync.Mutex
	ispCache ISPInfo
)

func publicIP(ctx context.Context, url string) string {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	a, err := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil {
		return "" // вместо адреса ответила, например, страница входа в чужую сеть Wi-Fi
	}
	return a.String()
}

// ISP узнаёт внешний IP, кому он принадлежит, и маршрут до интернета.
// Результат кешируется на 2 минуты.
func (c *Collector) ISP() ISPInfo {
	ispMu.Lock()
	defer ispMu.Unlock()
	if !ispCache.UpdatedAt.IsZero() && time.Since(ispCache.UpdatedAt) < 2*time.Minute && ispCache.Error == "" {
		return ispCache
	}
	info := ISPInfo{Supported: true, UpdatedAt: time.Now(), Hops: []Hop{}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		info.PublicIP = publicIP(ctx, "https://api.ipify.org")
		if ip6 := publicIP(ctx, "https://api64.ipify.org"); ip6 != info.PublicIP && strings.Contains(ip6, ":") {
			info.PublicIP6 = ip6
		}
	}()
	go func() {
		defer wg.Done()
		info.Hops = traceHops(ctx)
	}()
	wg.Wait()

	if info.PublicIP == "" {
		info.Error = "не удалось узнать внешний IP (нет интернета?)"
	} else {
		info.IP = LookupIP(info.PublicIP)
	}
	var hw sync.WaitGroup
	for i := range info.Hops {
		h := &info.Hops[i]
		h.Scope = scopeOf(h.IP)
		if h.IP == "" {
			continue
		}
		hw.Add(1)
		go func() {
			defer hw.Done()
			if h.Scope == "internet" {
				ii := LookupASN(h.IP)
				h.ASN, h.ASName = ii.ASN, ii.ASName
			}
			if names, err := net.DefaultResolver.LookupAddr(ctx, h.IP); err == nil && len(names) > 0 {
				h.Host = strings.TrimSuffix(names[0], ".")
			}
		}()
	}
	hw.Wait()
	ispCache = info
	return info
}

var (
	asnMu    sync.Mutex
	asnCache = map[string]IPInfo{}
)

// LookupASN узнаёт только автономную систему (быстро, через DNS).
// Удачные ответы кешируются; при неудаче пробуем ещё раз.
func LookupASN(ip string) IPInfo {
	asnMu.Lock()
	if v, ok := asnCache[ip]; ok {
		asnMu.Unlock()
		return v
	}
	asnMu.Unlock()
	info := IPInfo{IP: ip}
	a, err := parseAddr(ip)
	if err != nil {
		return info
	}
	for try := 0; try < 2 && info.ASN == ""; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		lookupCymru(ctx, a, &info)
		cancel()
	}
	if info.ASN != "" {
		asnMu.Lock()
		asnCache[ip] = info
		asnMu.Unlock()
	}
	return info
}
