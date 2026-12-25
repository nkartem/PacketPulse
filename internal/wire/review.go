package wire

import (
	"context"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nkartem/PacketPulse/internal/brand"
)

// Обзор пакетов: выводы простыми словами, статистика и связи для графа
// (окно «Анализ» на вкладке «Пакеты»). Считается по пакетам в памяти, сам
// агент для этого ничего не отправляет.

const (
	maxReviewFlows = 500 // столько связей получает страница
	maxReviewKeys  = 20_000
	reviewTop      = 10
	reviewSame     = 5 // выводов одного вида
	reviewBars     = 60
	brandAddrs     = 30 // адресов сервиса в фильтре

	scanWindow  = 10.0 // секунд
	scanPorts   = 10   // столько разных портов без ответа обычная программа не трогает
	sweepAddrs  = 15
	arpAddrs    = 20
	castMin     = 100
	castPerSec  = 10
	retransMin  = 30
	retransPart = 20 // каждый двадцатый сегмент, то есть 5%
	silentMin   = 10
	silentWait  = 3.0 // столько ждём ответа на SYN
	refusedMin  = 5
	noNameMin   = 30
	dnsFailMin  = 5
)

// Finding это один вывод. Who приходит из пакетов, переводить его нельзя.
type Finding struct {
	Kind   string `json:"kind"`
	Level  string `json:"level"` // bad, warn, info
	Title  string `json:"title"`
	Text   string `json:"text"`
	Who    string `json:"who,omitempty"`
	Filter string `json:"filter,omitempty"` // показать эти пакеты в списке
}

// Share это строка «кто сколько».
type Share struct {
	Name    string `json:"name"`
	Host    string `json:"host,omitempty"`
	Packets int    `json:"packets"`
	Bytes   int    `json:"bytes"`
	Self    bool   `json:"self,omitempty"`
	Filter  string `json:"filter,omitempty"`
}

// Flow это связь на графе: кто начал разговор, чем и с кем.
type Flow struct {
	Client     string   `json:"client"`
	ClientSelf bool     `json:"clientSelf,omitempty"`
	Server     string   `json:"server"`
	ServerSelf bool     `json:"serverSelf,omitempty"`
	Cast       bool     `json:"cast,omitempty"`  // рассылка всем или группе
	Host       string   `json:"host,omitempty"`  // имя из TLS, HTTP или DNS
	Brand      string   `json:"brand,omitempty"` // известный сервис по этому имени
	App        string   `json:"app"`
	L4         string   `json:"l4,omitempty"`
	Port       int      `json:"port,omitempty"`
	Ports      int      `json:"ports,omitempty"` // перебор портов: сколько их
	Addrs      int      `json:"addrs,omitempty"` // перебор адресов: сколько их
	Proc       string   `json:"proc,omitempty"`
	Conns      int      `json:"conns"`
	Packets    int      `json:"packets"`
	Up         int      `json:"up"` // байт от начавшего
	Down       int      `json:"down"`
	Label      string   `json:"label"` // normal, standard, suspicious
	Reasons    []string `json:"reasons,omitempty"`
	Filter     string   `json:"filter,omitempty"`
}

// Review это ответ /api/wire/review.
type Review struct {
	Source    string    `json:"source"`
	Packets   int       `json:"packets"`
	Bytes     int       `json:"bytes"`
	Start     time.Time `json:"start"`
	Duration  float64   `json:"duration"`
	Level     string    `json:"level"` // ok, warn, bad
	Findings  []Finding `json:"findings"`
	Bars      []int     `json:"bars"`
	Protos    []Share   `json:"protos"`
	Hosts     []Share   `json:"hosts"`
	Procs     []Share   `json:"procs"`
	Brands    []Share   `json:"brands"` // известные сервисы: YouTube, Steam
	Flows     []Flow    `json:"flows"`
	FlowCount int       `json:"flowCount"`
}

// dialog это один разговор: поток TCP или UDP либо пакеты двух адресов.
type dialog struct {
	a, b        netip.Addr // a отправил первый увиденный пакет
	ap, bp      uint16
	an, bn      string // адреса словами
	l4          uint8
	byB         bool // начал b
	sure        bool // начало видно по SYN
	app, proc   string
	host        string
	cast        bool
	packets     int
	bytes       [2]int // от a, от b
	start       float64
	iface       string
	syn, synack bool
	rst         bool // отказ сервера
	data        bool
	seen        [2]bool
	next        [2]uint32
	label       int
	reasons     []string
	scan, sweep bool
	basicAuth   bool
}

func (t *dialog) client() (netip.Addr, string) {
	if t.byB {
		return t.b, t.bn
	}
	return t.a, t.an
}

func (t *dialog) server() (netip.Addr, string, uint16) {
	if t.byB {
		return t.a, t.an, t.ap
	}
	return t.b, t.bn, t.bp
}

func (t *dialog) mark(level int, why string) {
	t.label = max(t.label, level)
	if !slices.Contains(t.reasons, why) {
		t.reasons = append(t.reasons, why)
	}
}

// lowerProtos это уровни под протоколом приложения.
var lowerProtos = map[string]bool{"frame": true, "eth": true, "vlan": true, "null": true, "pktap": true, "sll": true, "ip": true, "ipv6": true, "data": true}

// appProto берёт из цепочки протоколов тот, ради которого шёл пакет. Внутри
// ошибки ICMP лежит начало чужого пакета, его не считаем.
func appProto(path string) string {
	last := "data"
	for path != "" {
		var p string
		p, path, _ = strings.Cut(path, ":")
		if lowerProtos[p] {
			if last == "data" && p != "frame" && p != "data" {
				last = p
			}
			continue
		}
		if p == "tcp" || p == "udp" {
			if next, _, _ := strings.Cut(path, ":"); next != "" && !lowerProtos[next] {
				return next
			}
		}
		return p
	}
	return last
}

func appName(p string) string {
	if c, ok := protoColumn[p]; ok {
		return c
	}
	return strings.ToUpper(p)
}

func isCast(a netip.Addr) bool {
	if a.IsMulticast() {
		return true
	}
	b := a.As16()
	return a.Is4() && b[15] == 255 && (a.IsPrivate() || a.IsLinkLocalUnicast() || b[12] == 255)
}

// procName убирает PID: «curl (42)» и «curl (43)» это одна программа.
func procName(s string) string {
	if i := strings.LastIndex(s, " ("); i > 0 && strings.HasSuffix(s, ")") {
		return s[:i]
	}
	return s
}

func fieldText(r *Result, field string) string {
	if vs := r.fields[field]; len(vs) > 0 {
		return printable([]byte(vs[0].s), 120)
	}
	return ""
}

// moment это событие во времени: чего коснулись и когда.
type moment struct {
	t float64
	v string
}

// burst: сколько разных значений попало в одно окно времени.
func burst(ms []moment, window float64) int {
	sort.SliceStable(ms, func(i, j int) bool { return ms[i].t < ms[j].t })
	in, best, from := map[string]int{}, 0, 0
	for _, m := range ms {
		in[m.v]++
		for m.t-ms[from].t > window {
			if in[ms[from].v]--; in[ms[from].v] == 0 {
				delete(in, ms[from].v)
			}
			from++
		}
		best = max(best, len(in))
	}
	return best
}

func srcField(a netip.Addr) string { return strings.TrimSuffix(addrField(a), ".addr") + ".src" }
func dstField(a netip.Addr) string { return strings.TrimSuffix(addrField(a), ".addr") + ".dst" }

const synOnly = " && tcp.flags.syn == 1 && tcp.flags.ack == 0"

type arpHost struct {
	macs []string
	asks []moment
}

type castFrom struct {
	n           int
	first, last float64
	addr        netip.Addr
}

type reviewer struct {
	own       func(netip.Addr) bool
	dialogs   []*dialog
	names     map[netip.Addr]string // имя из ответов DNS
	arp       map[netip.Addr]*arpHost
	casts     map[string]*castFrom
	noName    map[string]bool
	dnsFails  int
	malformed int
	segs      int
	again     int
	end       float64
	out       []Finding
}

var (
	wantARP  = map[string]bool{"arp.opcode": true, "arp.src.hw_mac": true, "arp.src.proto_ipv4": true, "arp.dst.proto_ipv4": true}
	wantDNS  = map[string]bool{"dns.flags.response": true, "dns.flags.rcode": true, "dns.qry.name": true, "dns.a": true, "dns.aaaa": true}
	wantTLS  = map[string]bool{"tls.handshake.extensions_server_name": true}
	wantHTTP = map[string]bool{"http.host": true, "http.authorization": true}
)

// Review считает обзор по пакетам, подходящим под фильтр. own узнаёт адреса
// этого компьютера; для открытого файла не нужен: там чужая сеть.
func (s *Session) Review(ctx context.Context, expr string, own func(netip.Addr) bool) (*Review, error) {
	sel, err := s.Export(expr)
	if err != nil {
		return nil, err
	}
	_, _, first := s.snapshot()
	st := s.Status()
	if own == nil || st.Source == "file" {
		own = func(netip.Addr) bool { return false }
	}
	res := &Review{Source: st.Source, Packets: len(sel), Level: "ok", Findings: []Finding{}, Bars: make([]int, reviewBars),
		Protos: []Share{}, Hosts: []Share{}, Procs: []Share{}, Flows: []Flow{}}
	if len(sel) == 0 {
		return res, nil
	}
	rv := &reviewer{own: own, names: map[netip.Addr]string{}, arp: map[netip.Addr]*arpHost{}, casts: map[string]*castFrom{}, noName: map[string]bool{}}

	// Время в файле может идти не по порядку, поэтому края ищем.
	lo, hi := sel[0].Time, sel[0].Time
	for _, f := range sel {
		if f.Time.Before(lo) {
			lo = f.Time
		}
		if f.Time.After(hi) {
			hi = f.Time
		}
	}
	res.Start, res.Duration = lo, hi.Sub(lo).Seconds()
	rv.end = res.Duration

	protos, hosts, procs := shares{}, shares{}, shares{}
	byStream := map[[2]int32]*dialog{}
	byPair := map[[3]string]*dialog{}
	for i, f := range sel {
		if i%1024 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		t := f.Time.Sub(lo).Seconds()
		res.Bytes += f.OrigLen
		res.Bars[min(int(float64(reviewBars)*t/max(res.Duration, 1e-9)), reviewBars-1)]++
		app := appProto(f.path)
		protos.add(app, f.OrigLen)
		if p := procName(f.row.Proc); p != "" {
			procs.add(p, f.OrigLen)
		}
		if n := f.net; n.Src.IsValid() {
			hosts.add(n.Src.String(), f.OrigLen)
			if n.Dst != n.Src {
				hosts.add(n.Dst.String(), f.OrigLen)
			}
		}
		rv.frame(f, s.ctx(f, first), t, app, byStream, byPair)
	}

	rv.findScans()
	rv.findARP()
	rv.findOpen()
	attacks, err := s.Attacks(ctx, expr)
	if err != nil {
		return nil, err
	}
	if n := len(attacks.Items); n > 0 {
		rv.add("attacks", "bad", "Признаки атак в запросах HTTP", "Найдено признаков: "+itoa(n)+". Совпадение не значит, что атака удалась: посмотрите запросы и ответы сервера.", "", "")
		hit := map[int32]bool{}
		for _, a := range attacks.Items {
			hit[a.Stream] = true
		}
		for k, t := range byStream {
			if k[0] == 6 && hit[k[1]] {
				t.mark(2, "Признаки атак в запросах HTTP")
			}
		}
	}
	rv.findQuality()

	order := map[string]int{"bad": 0, "warn": 1, "info": 2}
	slices.SortStableFunc(rv.out, func(a, b Finding) int { return order[a.Level] - order[b.Level] })
	res.Findings = append(res.Findings, rv.out...)
	if len(rv.out) > 0 && rv.out[0].Level != "info" {
		res.Level = rv.out[0].Level
	}

	res.Protos = protos.top(func(x *Share) {
		if _, ok := FieldInfo[x.Name]; ok {
			x.Filter = x.Name
		}
		x.Name = appName(x.Name)
	})
	res.Hosts = hosts.top(func(x *Share) {
		if a, err := netip.ParseAddr(x.Name); err == nil {
			x.Host, x.Self, x.Filter = rv.names[a], own(a), addrField(a)+" == "+a.WithZone("").String()
		}
	})
	res.Procs = procs.top(func(x *Share) {
		if x.Name != "" {
			x.Filter = "pktap.cmdname == " + quoteFilter(x.Name)
		}
	})
	res.Flows, res.FlowCount = rv.flows()
	res.Brands = brandShares(res.Flows)
	return res, nil
}

// brandShares складывает связи с одним сервисом. Фильтр перечисляет его адреса;
// если их слишком много, фильтра нет: неполный скрыл бы часть пакетов.
func brandShares(flows []Flow) []Share {
	sum := shares{}
	addrs := map[string][]string{}
	for _, f := range flows {
		if f.Brand == "" {
			continue
		}
		s := sum[f.Brand]
		if s == nil {
			s = &Share{Name: f.Brand}
			sum[f.Brand] = s
		}
		s.Packets += f.Packets
		s.Bytes += f.Up + f.Down
		if a, err := netip.ParseAddr(f.Server); err == nil {
			if x := addrField(a) + " == " + a.WithZone("").String(); !slices.Contains(addrs[f.Brand], x) {
				addrs[f.Brand] = append(addrs[f.Brand], x)
			}
		}
	}
	return sum.top(func(x *Share) {
		if list := addrs[x.Name]; len(list) <= brandAddrs {
			x.Filter = strings.Join(list, " || ")
		}
	})
}

// frame добавляет кадр в его разговор и собирает то, что нужно выводам.
func (rv *reviewer) frame(f *Frame, ctx Ctx, t float64, app string, byStream map[[2]int32]*dialog, byPair map[[3]string]*dialog) {
	n := f.net
	var want map[string]bool
	switch app {
	case "arp":
		want = wantARP
	case "dns":
		want = wantDNS
	case "tls":
		want = wantTLS
	case "http":
		want = wantHTTP
	}
	// Заново разбираем только то, о чём нужно знать больше, чем есть в списке.
	var r *Result
	if want != nil || n.L4 == 6 || f.row.Cls == "bad" {
		r = Dissect(f, ctx, false, want)
		if r.Malformed {
			rv.malformed++
		}
	}

	src, dst := f.row.Src, f.row.Dst
	cast := dst == "ff:ff:ff:ff:ff:ff"
	sa, da := n.Src, n.Dst
	if n.Src.IsValid() {
		src, dst, cast = sa.String(), da.String(), isCast(da)
	}
	if app == "arp" && r != nil {
		if vs, vd := r.fields["arp.src.proto_ipv4"], r.fields["arp.dst.proto_ipv4"]; len(vs) > 0 && len(vd) > 0 && vs[0].ip.IsValid() && vd[0].ip.IsValid() {
			rv.noteARP(r, vs[0].ip, vd[0].ip, t)
			sa, da = vs[0].ip, vd[0].ip
			src, dst = sa.String(), da.String()
		}
	}
	if cast {
		c := rv.casts[src]
		if c == nil && len(rv.casts) < maxReviewKeys {
			c = &castFrom{first: t, addr: n.Src}
			rv.casts[src] = c
		}
		if c != nil {
			c.n++
			c.last = t
		}
		if app == "arp" {
			da, dst = netip.Addr{}, "" // спрашивают всех, а не того, кого ищут
		}
	}
	if app == "dns" && r != nil {
		rv.noteDNS(r)
	}

	var tk *dialog
	if f.stream >= 0 {
		k := [2]int32{int32(n.L4), f.stream}
		if tk = byStream[k]; tk == nil {
			tk = &dialog{}
			byStream[k] = tk
		}
	} else {
		k := [3]string{src, dst, app}
		if tk = byPair[k]; tk == nil {
			if tk = byPair[[3]string{dst, src, app}]; tk == nil {
				tk = &dialog{}
				byPair[k] = tk
			}
		}
	}
	if tk.packets == 0 {
		*tk = dialog{a: sa, b: da, ap: n.SPort, bp: n.DPort, an: src, bn: dst, l4: n.L4, app: app, cast: cast, start: t, iface: f.Iface}
		// Начала не видно: сервер там, где служебный порт.
		tk.byB = n.L4 != 0 && !cast && n.SPort < 1024 && n.DPort >= 1024
		rv.dialogs = append(rv.dialogs, tk)
	}
	dir := 0
	if src != tk.an || n.L4 != 0 && (sa != tk.a || n.SPort != tk.ap) {
		dir = 1
	}
	tk.packets++
	tk.bytes[dir] += f.OrigLen
	if tk.app == "tcp" || tk.app == "udp" {
		tk.app = app
	}
	if tk.proc == "" {
		tk.proc = procName(f.row.Proc)
	}
	if r == nil {
		return
	}
	if h := fieldText(r, "tls.handshake.extensions_server_name"); h != "" {
		tk.host = h
	} else if h := fieldText(r, "http.host"); h != "" && tk.host == "" {
		if name, _, ok := strings.Cut(h, ":"); ok && !strings.HasPrefix(h, "[") {
			h = name
		}
		if _, err := netip.ParseAddr(h); err != nil {
			tk.host = h
		}
	}
	if a := fieldText(r, "http.authorization"); len(a) > 6 && strings.EqualFold(a[:6], "basic ") {
		tk.basicAuth = true
	}
	if r.TCP.OK {
		rv.tcp(tk, f, r.TCP, dir)
	}
}

func (rv *reviewer) tcp(tk *dialog, f *Frame, c TCPInfo, dir int) {
	switch {
	case c.SYN && !c.ACK:
		if !tk.sure {
			tk.sure, tk.byB = true, dir == 1
		}
		tk.syn = true
	case c.SYN:
		if !tk.sure {
			tk.sure, tk.byB = true, dir == 0
		}
		tk.synack = true
	case c.RST && !tk.synack && (dir == 1) != tk.byB:
		tk.rst = true
	}
	tk.data = tk.data || c.PayLen > 0
	// Один пакет, пойманный на двух картах, это не повтор.
	if f.Iface != tk.iface {
		return
	}
	end := c.Seq + uint32(c.PayLen)
	if c.SYN {
		tk.seen[dir], tk.next[dir] = true, end+1
		return
	}
	// Один байт это обычно проверка, что соединение живо.
	if c.PayLen > 1 {
		rv.segs++
		if tk.seen[dir] && int32(end-tk.next[dir]) <= 0 {
			rv.again++
			return
		}
	}
	if c.PayLen > 0 && (!tk.seen[dir] || int32(end-tk.next[dir]) > 0) {
		tk.seen[dir], tk.next[dir] = true, end
	}
}

func (rv *reviewer) noteARP(r *Result, src, dst netip.Addr, t float64) {
	if src.IsUnspecified() || len(rv.arp) >= maxReviewKeys && rv.arp[src] == nil {
		return // 0.0.0.0: устройство только проверяет, свободен ли адрес
	}
	h := rv.arp[src]
	if h == nil {
		h = &arpHost{}
		rv.arp[src] = h
	}
	if m := fieldText(r, "arp.src.hw_mac"); m != "" && !slices.Contains(h.macs, m) && len(h.macs) < 8 {
		h.macs = append(h.macs, m)
	}
	if op := r.fields["arp.opcode"]; len(op) > 0 && op[0].n == 1 && src != dst {
		h.asks = append(h.asks, moment{t, dst.String()})
	}
}

func (rv *reviewer) noteDNS(r *Result) {
	if v := r.fields["dns.flags.response"]; len(v) == 0 || v[0].n != 1 {
		return
	}
	name := fieldText(r, "dns.qry.name")
	if rc := r.fields["dns.flags.rcode"]; len(rc) > 0 {
		switch {
		case rc[0].n == 3 && len(rv.noName) < maxReviewKeys:
			rv.noName[strings.ToLower(name)] = true
		case rc[0].n == 2 || rc[0].n == 5:
			rv.dnsFails++
		}
	}
	if name == "" {
		return
	}
	for _, k := range []string{"dns.a", "dns.aaaa"} {
		for _, v := range r.fields[k] {
			if v.ip.IsValid() && len(rv.names) < maxReviewKeys {
				rv.names[v.ip] = name
			}
		}
	}
}

func (rv *reviewer) add(kind, level, title, text, who, filter string) {
	n := 0
	for _, f := range rv.out {
		if f.Kind == kind {
			n++
		}
	}
	if n < reviewSame {
		rv.out = append(rv.out, Finding{kind, level, title, text, who, filter})
	}
}

// findScans ищет перебор портов и адресов: много попыток TCP без данных.
func (rv *reviewer) findScans() {
	type key struct {
		client, server netip.Addr
		port           uint16
	}
	ports, addrs := map[key][]*dialog{}, map[key][]*dialog{}
	var po, ao []key
	for _, t := range rv.dialogs {
		if !t.syn || t.data {
			continue
		}
		c, _ := t.client()
		s, _, _ := t.server()
		k := key{client: c, server: s}
		if ports[k] == nil {
			po = append(po, k)
		}
		ports[k] = append(ports[k], t)
	}
	for _, k := range po {
		ts := ports[k]
		ms := make([]moment, len(ts))
		for i, t := range ts {
			_, _, p := t.server()
			ms[i] = moment{t.start, itoa(int(p))}
		}
		n := burst(ms, scanWindow)
		if n < scanPorts {
			continue
		}
		title, text, level := "Перебор портов", "Разных портов за 10 секунд: "+itoa(n)+". Так ищут, к чему можно подключиться. Если это не ваша проверка сети, разберитесь с тем, кто её начал.", "bad"
		if rv.ownCheck(k.client, k.server, ts) {
			title, level = "Этот Mac проверял порты", "info"
			text = "Разных портов за 10 секунд: " + itoa(n) + ". PacketPulse делает это сам, когда узнаёт тип устройства или проверяет порты."
		}
		for _, t := range ts {
			t.scan = true
			if level == "bad" {
				t.mark(2, title)
			}
		}
		rv.add("scan", level, title, text, k.client.String()+" → "+k.server.String(),
			srcField(k.client)+" == "+k.client.WithZone("").String()+" && "+dstField(k.server)+" == "+k.server.WithZone("").String()+synOnly)
	}
	for _, t := range rv.dialogs {
		if !t.syn || t.data || t.scan {
			continue
		}
		c, _ := t.client()
		_, _, p := t.server()
		k := key{client: c, port: p}
		if addrs[k] == nil {
			ao = append(ao, k)
		}
		addrs[k] = append(addrs[k], t)
	}
	for _, k := range ao {
		ts := addrs[k]
		ms := make([]moment, len(ts))
		private := true
		for i, t := range ts {
			s, name, _ := t.server()
			ms[i] = moment{t.start, name}
			private = private && localAddr(s)
		}
		n := burst(ms, scanWindow)
		if n < sweepAddrs {
			continue
		}
		title, text, level := "Перебор адресов", "Разных адресов за 10 секунд: "+itoa(n)+". Так ищут компьютеры с открытым портом. То же бывает, когда пропал интернет и программы не могут соединиться.", "warn"
		if s, _, _ := ts[0].server(); private && rv.ownCheck(k.client, s, ts) {
			title, level = "Этот Mac искал устройства в сети", "info"
			text = "Разных адресов за 10 секунд: " + itoa(n) + ". PacketPulse делает это сам, когда составляет карту сети."
		}
		for _, t := range ts {
			t.sweep = true
			if level == "warn" {
				t.mark(1, title)
			}
		}
		rv.add("sweep", level, title, text, k.client.String()+" → TCP "+itoa(int(k.port)),
			srcField(k.client)+" == "+k.client.WithZone("").String()+" && tcp.dstport == "+itoa(int(k.port))+synOnly)
	}
}

func localAddr(a netip.Addr) bool { return a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback() }

// ownCheck: похоже на проверку, которую PacketPulse делает сам. Если видно,
// что пакеты отправила другая программа, это уже не она.
func (rv *reviewer) ownCheck(client, server netip.Addr, ts []*dialog) bool {
	if !rv.own(client) || !localAddr(server) {
		return false
	}
	return !slices.ContainsFunc(ts, func(t *dialog) bool { return t.proc != "" && t.proc != "packetpulse" })
}

func (rv *reviewer) findARP() {
	ips := make([]netip.Addr, 0, len(rv.arp))
	for ip := range rv.arp {
		ips = append(ips, ip)
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	for _, ip := range ips {
		h := rv.arp[ip]
		if len(h.macs) > 1 {
			const title = "Один IP-адрес у нескольких MAC-адресов"
			rv.add("arp", "warn", title, "Так бывает, когда адрес перешёл к другому устройству или компьютер в сети отвечает за спящего соседа. Но так же выглядит подмена адреса, чтобы перехватить трафик. Кнопка «Смотреть трафик этого устройства» в PacketPulse тоже это делает.",
				ip.String()+": "+strings.Join(h.macs, ", "), "arp.src.proto_ipv4 == "+ip.String())
			rv.markARP(ip, title)
		}
		if n := burst(h.asks, scanWindow); n >= arpAddrs {
			filter := "arp.opcode == 1 && arp.src.proto_ipv4 == " + ip.String()
			if rv.own(ip) {
				rv.add("arpscan", "info", "Этот Mac искал устройства в сети", "Разных адресов за 10 секунд: "+itoa(n)+". PacketPulse делает это сам, когда составляет карту сети.", ip.String(), filter)
				continue
			}
			const title = "Поиск устройств в сети"
			rv.add("arpscan", "warn", title, "Разных адресов за 10 секунд: "+itoa(n)+". Для роутера это обычно. Так же работают программы поиска устройств и заражённые компьютеры.", ip.String(), filter)
			rv.markARP(ip, title)
		}
	}
}

func (rv *reviewer) markARP(ip netip.Addr, why string) {
	for _, t := range rv.dialogs {
		if t.app == "arp" && t.a == ip {
			t.mark(1, why)
		}
	}
}

// findOpen ищет то, что передают без шифрования.
func (rv *reviewer) findOpen() {
	const open, basic = "Данные идут без шифрования", "Пароль передали без шифрования"
	count := map[string]int{}
	http, auth := 0, 0
	for _, t := range rv.dialogs {
		if t.l4 != 6 || !t.data {
			continue
		}
		_, _, port := t.server()
		if name := map[uint16]string{23: "Telnet", 21: "FTP"}[port]; name != "" && t.app == "tcp" {
			count[name]++
			t.mark(1, open)
		}
		if t.app == "http" {
			http++
		}
		if t.basicAuth {
			auth++
			t.mark(1, basic)
		}
	}
	for _, x := range [][2]string{{"Telnet", "tcp.port == 23"}, {"FTP", "tcp.port == 21"}} {
		if n := count[x[0]]; n > 0 {
			rv.add("open", "warn", open, "Соединений: "+itoa(n)+". Пароль в таком соединении виден всем, кто слушает сеть. Лучше выключить этот сервис.", x[0], x[1])
		}
	}
	if auth > 0 {
		rv.add("auth", "warn", basic, "Соединений: "+itoa(auth)+". Имя и пароль ушли в заголовке HTTP, их видит каждый, кто слушает сеть. Если это ваш пароль, смените его и откройте сайт по HTTPS.", "", "http.authorization")
	}
	if http > 0 {
		rv.add("http", "info", "Есть обмен по HTTP без шифрования", "Соединений: "+itoa(http)+". Содержимое таких страниц видно всем, кто слушает сеть.", "", "http")
	}
}

func (rv *reviewer) findQuality() {
	tried, silent, refused := 0, 0, 0
	for _, t := range rv.dialogs {
		if !t.syn || t.scan || t.sweep {
			continue
		}
		tried++
		switch {
		case t.synack || t.data:
		case t.rst:
			refused++
		case rv.end-t.start >= silentWait:
			silent++
		}
	}
	if silent >= silentMin && silent*5 >= tried {
		rv.add("silent", "warn", "Многие соединения остались без ответа", "Без ответа: "+itoa(silent)+" из "+itoa(tried)+". Сервер выключен, его закрывает брандмауэр или пропала связь.", "", "tcp.flags.syn == 1")
	}
	if refused >= refusedMin {
		rv.add("refused", "info", "Серверы отказывали в соединении", "Отказов: "+itoa(refused)+". На этих портах никто не слушает.", "", "tcp.flags.reset == 1")
	}
	if rv.again >= retransMin && rv.again*retransPart >= rv.segs {
		rv.add("again", "warn", "Много повторных пакетов TCP", "Повторов: "+itoa(rv.again)+" из "+itoa(rv.segs)+". Часть пакетов теряется или приходит не по порядку: слабый Wi-Fi или перегруженная сеть.", "", "")
	}
	if n := len(rv.noName); n >= noNameMin {
		rv.add("noname", "warn", "Много запросов к несуществующим сайтам", "Разных имён: "+itoa(n)+". Бывает из-за блокировки рекламы, но так же вредоносные программы ищут свой сервер.", "", "dns.flags.rcode == 3")
	}
	if rv.dnsFails >= dnsFailMin {
		rv.add("dnsfail", "warn", "DNS-сервер не отвечает на запросы", "Ответов с ошибкой: "+itoa(rv.dnsFails)+". Сайты могут не открываться. Попробуйте другой DNS-сервер.", "", "dns.flags.rcode == 2 || dns.flags.rcode == 5")
	}
	names := make([]string, 0, len(rv.casts))
	for k := range rv.casts {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := rv.casts[names[i]], rv.casts[names[j]]
		return a.n > b.n || a.n == b.n && names[i] < names[j]
	})
	for _, k := range names {
		c := rv.casts[k]
		rate := float64(c.n) / max(c.last-c.first, 1)
		if c.n < castMin || rate < castPerSec {
			continue
		}
		const title = "Слишком много рассылок"
		filter := ""
		if c.addr.IsValid() {
			filter = srcField(c.addr) + " == " + c.addr.WithZone("").String()
		}
		rv.add("cast", "warn", title, "Рассылок всем в секунду: "+itoa(int(rate))+". Они занимают Wi-Fi у всех устройств. Помогает перезагрузка устройства.", k, filter)
		for _, t := range rv.dialogs {
			if t.cast && t.an == k {
				t.mark(1, title)
			}
		}
	}
	if rv.malformed > 0 {
		rv.add("malformed", "info", "Есть повреждённые пакеты", "Пакетов: "+itoa(rv.malformed)+". Обычно это обрезанные при захвате или незнакомые разборщику пакеты.", "", "_ws.malformed")
	}
}

// flows складывает разговоры в связи графа. Перебор становится одной связью,
// иначе он занял бы всю картинку.
func (rv *reviewer) flows() ([]Flow, int) {
	type key struct {
		client, server, app, proc, host string
		l4                              uint8
		port                            uint16
		scan, sweep                     bool
	}
	type group struct {
		Flow
		label int
		seen  map[string]bool
	}
	m := map[key]*group{}
	var all []*group
	for _, t := range rv.dialogs {
		ca, cn := t.client()
		sa, sn, port := t.server()
		k := key{cn, sn, t.app, t.proc, "", t.l4, port, t.scan, t.sweep}
		host := t.host
		switch {
		case t.scan:
			k.port = 0
		case t.sweep:
			k.server = ""
		}
		if host == "" && !t.sweep {
			host = rv.names[sa]
		}
		if t.sweep {
			host = ""
		}
		k.host = host
		g := m[k]
		if g == nil {
			g = &group{seen: map[string]bool{}, Flow: Flow{Client: cn, ClientSelf: ca.IsValid() && rv.own(ca), Server: k.server,
				ServerSelf: k.server != "" && sa.IsValid() && rv.own(sa), Cast: t.cast, Host: host, App: appName(t.app), Port: int(k.port), Proc: t.proc}}
			g.Brand, _ = brand.Of(host, "")
			g.L4 = map[uint8]string{6: "TCP", 17: "UDP"}[t.l4]
			g.Filter = flowFilter(t, k.scan, k.sweep)
			m[k] = g
			all = append(all, g)
		}
		up, down := t.bytes[0], t.bytes[1]
		if t.byB {
			up, down = down, up
		}
		g.Conns++
		g.Packets += t.packets
		g.Up += up
		g.Down += down
		g.label = max(g.label, t.label)
		for _, why := range t.reasons {
			if !slices.Contains(g.Reasons, why) {
				g.Reasons = append(g.Reasons, why)
			}
		}
		if t.scan {
			g.seen[itoa(int(port))] = true
			g.Ports = len(g.seen)
		} else if t.sweep {
			g.seen[sn] = true
			g.Addrs = len(g.seen)
		}
	}
	slices.SortStableFunc(all, func(a, b *group) int {
		if a.label != b.label {
			return b.label - a.label
		}
		return b.Up + b.Down - a.Up - a.Down
	})
	out := make([]Flow, 0, min(len(all), maxReviewFlows))
	for _, g := range all[:min(len(all), maxReviewFlows)] {
		g.Label = [...]string{"normal", "standard", "suspicious"}[g.label]
		out = append(out, g.Flow)
	}
	return out, len(all)
}

// flowFilter это фильтр отображения, который оставит в списке пакеты связи.
func flowFilter(t *dialog, scan, sweep bool) string {
	ca, cn := t.client()
	sa, sn, port := t.server()
	_, known := FieldInfo[t.app]
	if t.app == "arp" {
		if ca.IsValid() {
			return "arp.src.proto_ipv4 == " + ca.String()
		}
		return "arp"
	}
	if !ca.IsValid() || !sa.IsValid() {
		if len(cn) == 17 && len(sn) == 17 {
			return "eth.addr == " + cn + " && eth.addr == " + sn
		}
		if known {
			return t.app
		}
		return ""
	}
	client := addrField(ca) + " == " + ca.WithZone("").String()
	if sweep {
		return client + " && tcp.dstport == " + itoa(int(port)) + synOnly
	}
	f := client + " && " + addrField(sa) + " == " + sa.WithZone("").String()
	switch {
	case scan:
		return f + " && tcp.flags.syn == 1"
	case t.l4 == 6:
		return f + " && tcp.port == " + itoa(int(port))
	case t.l4 == 17:
		return f + " && udp.port == " + itoa(int(port))
	case known:
		return f + " && " + t.app
	}
	return f
}

type shares map[string]*Share

func (m shares) add(name string, n int) {
	x := m[name]
	if x == nil {
		if len(m) >= maxReviewKeys {
			return
		}
		x = &Share{Name: name}
		m[name] = x
	}
	x.Packets++
	x.Bytes += n
}

// top возвращает самых крупных по объёму.
func (m shares) top(fix func(*Share)) []Share {
	out := make([]Share, 0, len(m))
	for _, x := range m {
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b Share) int {
		if a.Bytes != b.Bytes {
			return b.Bytes - a.Bytes
		}
		return strings.Compare(a.Name, b.Name)
	})
	out = out[:min(len(out), reviewTop)]
	for i := range out {
		fix(&out[i])
	}
	return out
}
