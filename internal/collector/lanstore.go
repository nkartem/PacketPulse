package collector

import (
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Живой список устройств в сети.
//
// Устройства попадают в общую память из трёх источников:
//   - ARP-таблица ядра (кого Mac недавно видел);
//   - активный поиск: агент «стучится» на каждый адрес подсети, после чего
//     ответившие устройства появляются в ARP-таблице;
//   - захват пакетов (только с sudo): ARP-запросы и ответы, mDNS-имена
//     (iPhone.local и т. п.) и любые пакеты от соседей по сети.
//
// Память помнит, когда устройство появилось впервые и когда было видно
// последний раз, поэтому список показывает и новые, и пропавшие устройства.

const (
	devOnlineWindow = 3 * time.Minute // видели пакет от устройства недавно: «в сети»
	devForget       = 24 * time.Hour  // через сутки без вестей забываем
	devMax          = 4096
	dhcpSave        = time.Hour        // то же имя чаще в базу не пишем
	devNewWindow    = 10 * time.Minute // «новое» устройство
	scanEvery       = 5 * time.Minute  // автоматический поиск, пока страницу смотрят
	scanMaxHosts    = 1024             // больше /22 не опрашиваем
	scanGap         = 3 * time.Millisecond
	scanPasses      = 2
)

type devRec struct {
	ip, mac, iface, name string
	first, last          time.Time // когда впервые / последний раз видели
	sources              map[string]bool
	traffic              *devTraffic // только когда агент под sudo слушает сеть
}

type lanState struct {
	mu        sync.Mutex
	start     time.Time
	baseline  time.Time // конец первого поиска: что появилось позже, то «новое»
	devs      map[string]*devRec
	scanning  bool
	scanStart time.Time
	scanEnd   time.Time
	scanTotal int
	scanSent  int
	scanNet   string
	lastAsk   time.Time
}

var lanMem = &lanState{start: time.Now(), devs: map[string]*devRec{}}

// noteDevice запоминает, что устройство подало признаки жизни.
// Пустые mac и name не затирают уже известные значения.
func noteDevice(ip, mac, iface, name, source string) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return
	}
	mac = normMAC(mac)
	if mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" {
		mac = ""
	}
	now := time.Now()
	lanMem.mu.Lock()
	defer lanMem.mu.Unlock()
	d := lanMem.devs[ip]
	if d == nil {
		if len(lanMem.devs) >= devMax {
			return // так много устройств дома не бывает: кто-то шлёт поддельные адреса
		}
		d = &devRec{ip: ip, first: now, sources: map[string]bool{}}
		lanMem.devs[ip] = d
	}
	if mac != "" {
		d.mac = mac
	}
	if iface != "" {
		d.iface = iface
	}
	if name != "" {
		d.name = name
	}
	if source != "mdns" || d.last.IsZero() {
		d.last = now // mDNS-ответ может прийти «за другого», он не доказывает, что устройство в сети
	}
	d.sources[source] = true
}

// mergeLAN объединяет текущую ARP-таблицу (inARP: ip → true) и память в
// итоговый список. prefix ограничивает список подсетью Mac.
func mergeLAN(devs []Device, inARP map[string]bool, prefix netip.Prefix, gateway string) []Device {
	now := time.Now()
	lanMem.mu.Lock()
	defer lanMem.mu.Unlock()
	byIP := map[string]int{}
	for i := range devs {
		byIP[devs[i].IP] = i
	}
	for ip, r := range lanMem.devs {
		if now.Sub(r.last) > devForget {
			delete(lanMem.devs, ip)
			continue
		}
		a, err := netip.ParseAddr(ip)
		if err != nil || (prefix.IsValid() && !prefix.Contains(a)) {
			continue
		}
		i, ok := byIP[ip]
		if !ok {
			devs = append(devs, Device{IP: ip, MAC: r.mac, Interface: r.iface, RandomMAC: isRandomMAC(r.mac),
				IsRouter: ip == gateway, Vendor: vendorOf(r.mac)})
			i = len(devs) - 1
			byIP[ip] = i
		}
		d := &devs[i]
		d.Name = r.name
		d.FirstSeen, d.LastSeen = r.first, r.last
		for s := range r.sources {
			d.Sources = append(d.Sources, s)
		}
		sort.Strings(d.Sources)
		d.Traffic = trafficOf(r.traffic, now)
		d.Online = d.IsSelf || inARP[ip] || now.Sub(r.last) < devOnlineWindow
		// «Новое» только то, что появилось после первого поиска, а не всё подряд при старте.
		d.New = !lanMem.baseline.IsZero() && r.first.After(lanMem.baseline) && now.Sub(r.first) < devNewWindow
	}
	sort.SliceStable(devs, func(i, j int) bool {
		a, b := devs[i], devs[j]
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		x, _ := netip.ParseAddr(a.IP)
		y, _ := netip.ParseAddr(b.IP)
		return x.Less(y)
	})
	return devs
}

func rank(d Device) int {
	switch {
	case d.IsSelf:
		return 0
	case d.IsRouter:
		return 1
	case d.Online:
		return 2
	}
	return 3
}

// scanInfo заполняет в LANInfo сведения о поиске.
func scanInfo(info *LANInfo) {
	lanMem.mu.Lock()
	defer lanMem.mu.Unlock()
	info.Scanning = lanMem.scanning
	info.ScanTotal, info.ScanSent, info.ScanNet = lanMem.scanTotal, lanMem.scanSent, lanMem.scanNet
	if !lanMem.scanEnd.IsZero() {
		t := lanMem.scanEnd
		info.LastScan = &t
	}
	info.Passive = captureEnabled()
}

// resetLAN забывает устройства: Mac подключился к другой сети.
func resetLAN() {
	lanMem.mu.Lock()
	defer lanMem.mu.Unlock()
	lanMem.devs = map[string]*devRec{}
	lanMem.scanEnd, lanMem.baseline = time.Time{}, time.Time{}
}

// wantAutoScan вызывается при каждом запросе списка: если пора, запускает поиск.
func wantAutoScan() bool {
	lanMem.mu.Lock()
	defer lanMem.mu.Unlock()
	lanMem.lastAsk = time.Now()
	return !lanMem.scanning && (lanMem.scanEnd.IsZero() || time.Since(lanMem.scanEnd) > scanEvery)
}

// scanTargets возвращает адреса для опроса. Сеть больше /22 урезаем до /24
// вокруг адреса Mac, чтобы не стучаться в тысячи чужих адресов.
func scanTargets(self netip.Prefix) (netip.Prefix, []netip.Addr) {
	p := self.Masked()
	if !p.Addr().Is4() {
		return p, nil
	}
	if p.Bits() < 22 {
		p, _ = self.Addr().Prefix(24)
	}
	var res []netip.Addr
	for a := p.Addr().Next(); p.Contains(a) && len(res) < scanMaxHosts; a = a.Next() {
		if !p.Contains(a.Next()) {
			break // последний адрес широковещательный
		}
		if a != self.Addr() {
			res = append(res, a)
		}
	}
	return p, res
}

// sweep шлёт по одному пустому UDP-пакету на порт 9 (discard) каждого адреса.
// Пакет сам по себе ничего не делает, но чтобы его отправить, Mac спрашивает
// по ARP «у кого этот адрес?», и каждое включённое устройство отвечает.
// После этого оно появляется в ARP-таблице, откуда его читает LAN().
func sweep(self netip.Prefix, done func()) bool {
	p, targets := scanTargets(self)
	lanMem.mu.Lock()
	if lanMem.scanning || len(targets) == 0 {
		lanMem.mu.Unlock()
		return false
	}
	lanMem.scanning, lanMem.scanStart = true, time.Now()
	lanMem.scanTotal, lanMem.scanSent, lanMem.scanNet = len(targets)*scanPasses, 0, p.String()
	lanMem.mu.Unlock()

	go func() {
		defer func() {
			lanMem.mu.Lock()
			lanMem.scanning, lanMem.scanEnd = false, time.Now()
			if lanMem.baseline.IsZero() {
				lanMem.baseline = lanMem.scanEnd.Add(5 * time.Second) // всё найденное первым поиском уже не «новое»
			}
			lanMem.mu.Unlock()
			if done != nil {
				done()
			}
		}()
		conn, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			return
		}
		defer conn.Close()
		// Два прохода: на первом многие устройства (особенно спящие телефоны)
		// не успевают ответить, второй их добирает.
		total := len(targets) * scanPasses
		for pass := 0; pass < scanPasses; pass++ {
			for i, a := range targets {
				if _, err := conn.WriteTo([]byte{0}, &net.UDPAddr{IP: a.AsSlice(), Port: 9}); err != nil &&
					strings.Contains(err.Error(), "buffer") {
					time.Sleep(50 * time.Millisecond) // очередь ARP переполнена, даём ядру передышку
				}
				time.Sleep(scanGap)
				if i%32 == 0 {
					lanMem.mu.Lock()
					lanMem.scanSent = pass*len(targets) + i + 1
					lanMem.mu.Unlock()
				}
			}
			if pass+1 < scanPasses {
				time.Sleep(1500 * time.Millisecond)
			}
		}
		lanMem.mu.Lock()
		lanMem.scanSent = total
		lanMem.mu.Unlock()
		time.Sleep(3 * time.Second) // ждём последние ARP-ответы
	}()
	return true
}

// ---------- что устройства шлют этому Mac (и обратно) ----------

const (
	devPktKeep  = 60  // последних пакетов на устройство
	feedKeep    = 300 // общая лента пакетов локальной сети
	sparkSecs   = 60  // график активности за минуту
	devTopProto = 4
)

// DevPacket это один пакет между Mac и соседом по сети.
type DevPacket struct {
	Time    time.Time `json:"time"`
	Device  string    `json:"device"` // IP соседа
	Dir     string    `json:"dir"`    // in: соседу → Mac, out: Mac → соседу, bcast: сосед → всем в сети
	Proto   string    `json:"proto"`  // TCP, UDP, ARP, ICMP
	Src     string    `json:"src"`
	Dst     string    `json:"dst"`
	Size    int       `json:"size"`
	Kind    string    `json:"kind"`    // короткое название: mDNS, SSDP, ARP, HTTPS…
	Summary string    `json:"summary"` // по-человечески: что это за пакет
}

// DevTraffic это сводка обмена с устройством.
type DevTraffic struct {
	InPkts    uint64     `json:"inPkts"`
	OutPkts   uint64     `json:"outPkts"`
	BcastPkts uint64     `json:"bcastPkts"`
	InBytes   uint64     `json:"inBytes"`
	OutBytes  uint64     `json:"outBytes"`
	LastIn    *time.Time `json:"lastIn,omitempty"`
	LastOut   *time.Time `json:"lastOut,omitempty"`
	Spark     []int      `json:"spark"` // пакетов в секунду за последнюю минуту (старые слева)
	Top       []string   `json:"top"`   // чаще всего: «mDNS ×120»
}

type devTraffic struct {
	in, out, bcast  uint64
	inB, outB       uint64
	lastIn, lastOut time.Time
	kinds           map[string]uint64
	buckets         [sparkSecs]int
	stamps          [sparkSecs]int64
	recent          []DevPacket
}

var lanFeed struct {
	mu   sync.Mutex
	pkts []DevPacket
}

// noteTraffic записывает пакет между Mac и соседом device.
func noteTraffic(p DevPacket) {
	now := p.Time
	lanMem.mu.Lock()
	d := lanMem.devs[p.Device]
	if d == nil {
		lanMem.mu.Unlock()
		return
	}
	if d.traffic == nil {
		d.traffic = &devTraffic{kinds: map[string]uint64{}}
	}
	t := d.traffic
	switch p.Dir {
	case "out":
		t.out++
		t.outB += uint64(p.Size)
		t.lastOut = now
	case "bcast":
		t.bcast++
		t.inB += uint64(p.Size)
		t.lastIn = now
	default:
		t.in++
		t.inB += uint64(p.Size)
		t.lastIn = now
	}
	t.kinds[p.Kind]++
	sec := now.Unix()
	i := int(sec % sparkSecs)
	if t.stamps[i] != sec {
		t.stamps[i], t.buckets[i] = sec, 0
	}
	t.buckets[i]++
	t.recent = append(t.recent, p)
	if len(t.recent) > devPktKeep {
		t.recent = t.recent[len(t.recent)-devPktKeep:]
	}
	lanMem.mu.Unlock()

	lanFeed.mu.Lock()
	lanFeed.pkts = append(lanFeed.pkts, p)
	if len(lanFeed.pkts) > feedKeep {
		lanFeed.pkts = lanFeed.pkts[len(lanFeed.pkts)-feedKeep:]
	}
	lanFeed.mu.Unlock()
}

// trafficOf собирает сводку; вызывать под lanMem.mu.
func trafficOf(t *devTraffic, now time.Time) *DevTraffic {
	if t == nil {
		return nil
	}
	r := &DevTraffic{InPkts: t.in, OutPkts: t.out, BcastPkts: t.bcast, InBytes: t.inB, OutBytes: t.outB,
		Spark: make([]int, sparkSecs), Top: []string{}}
	if !t.lastIn.IsZero() {
		x := t.lastIn
		r.LastIn = &x
	}
	if !t.lastOut.IsZero() {
		x := t.lastOut
		r.LastOut = &x
	}
	cur := now.Unix()
	for k := 0; k < sparkSecs; k++ {
		sec := cur - int64(sparkSecs-1-k)
		if i := int(sec % sparkSecs); t.stamps[i] == sec {
			r.Spark[k] = t.buckets[i]
		}
	}
	type kv struct {
		k string
		n uint64
	}
	var ks []kv
	for k, n := range t.kinds {
		ks = append(ks, kv{k, n})
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].n > ks[j].n || (ks[i].n == ks[j].n && ks[i].k < ks[j].k) })
	for i := 0; i < len(ks) && i < devTopProto; i++ {
		r.Top = append(r.Top, ks[i].k+" ×"+strconv.FormatUint(ks[i].n, 10))
	}
	return r
}

// LANPacketsResult это пакеты локальной сети для окна устройства и ленты.
type LANPacketsResult struct {
	Capture bool        `json:"capture"` // включён ли захват (агент под sudo)
	Packets []DevPacket `json:"packets"` // новые сверху
}

// LANPackets отдаёт последние пакеты устройства ip (пусто: всех устройств).
func LANPackets(ip string, limit int) LANPacketsResult {
	res := LANPacketsResult{Capture: captureEnabled(), Packets: []DevPacket{}}
	var src []DevPacket
	if ip == "" {
		lanFeed.mu.Lock()
		src = append(src, lanFeed.pkts...)
		lanFeed.mu.Unlock()
	} else {
		lanMem.mu.Lock()
		if d := lanMem.devs[ip]; d != nil && d.traffic != nil {
			src = append(src, d.traffic.recent...)
		}
		lanMem.mu.Unlock()
	}
	for i := len(src) - 1; i >= 0 && len(res.Packets) < limit; i-- {
		res.Packets = append(res.Packets, src[i])
	}
	return res
}

// ---------- имена, услышанные по DHCP ----------

// Телефоны со случайным MAC обычно молчат в mDNS и NetBIOS, но при получении
// адреса сообщают роутеру своё имя по DHCP (option 12) и класс поставщика
// (option 60). Агент под sudo слушает эти пакеты и подставляет имя по MAC —
// так устройство называется так же, как в списке клиентов роутера.

type dhcpRec struct {
	host, vendor string
	at           time.Time
}

var dhcpMem = struct {
	mu   sync.Mutex
	byID map[string]dhcpRec // MAC -> имя/vendor
}{byID: map[string]dhcpRec{}}

// noteDHCP запоминает имя и vendor class устройства и сохраняет их в базу.
func noteDHCP(mac, host, vendor string) {
	mac = normMAC(mac)
	if mac == "" || mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" {
		return
	}
	host, vendor = strings.TrimSpace(host), strings.TrimSpace(vendor)
	if host == "" && vendor == "" {
		return
	}
	dhcpMem.mu.Lock()
	r, known := dhcpMem.byID[mac]
	if !known && len(dhcpMem.byID) >= devMax {
		dhcpMem.mu.Unlock()
		return
	}
	was := r
	if host != "" {
		r.host = host
	}
	if vendor != "" {
		r.vendor = vendor
	}
	save := r != was || time.Since(r.at) > dhcpSave
	if save {
		r.at = time.Now()
	}
	dhcpMem.byID[mac] = r
	dhcpMem.mu.Unlock()
	if save && watchStore != nil {
		watchStore.SaveAutoName(mac, host, vendor, time.Now())
	}
}

// SetAutoNames загружает имена из DHCP, сохранённые в базе (при запуске агента).
func (c *Collector) SetAutoNames(names map[string]store.AutoName) {
	dhcpMem.mu.Lock()
	defer dhcpMem.mu.Unlock()
	for mac, a := range names {
		dhcpMem.byID[mac] = dhcpRec{host: a.Host, vendor: a.Vendor, at: a.At}
	}
}

// dhcpInfo возвращает имя и vendor class устройства по MAC, если они известны.
func dhcpInfo(mac string) (host, vendor string) {
	mac = normMAC(mac)
	if mac == "" {
		return "", ""
	}
	dhcpMem.mu.Lock()
	defer dhcpMem.mu.Unlock()
	r := dhcpMem.byID[mac]
	return r.host, r.vendor
}
