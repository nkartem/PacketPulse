package collector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Проверка устройства: порты и уязвимости, по кнопке или автоматически.
// Автоматически агент раз в сутки проверяет каждое устройство, по одному.
// В сети, где PacketPulse появился впервые (домашней), это включено сразу, а в
// новых сетях выключено: чужие устройства без спроса не трогаем.

const (
	checkEvery  = 24 * time.Hour
	checkRetry  = time.Hour // не вышло: следующая попытка через час
	portsFresh  = time.Hour // для проверки уязвимостей порты старше проверяем заново
	alarmScore  = 9.0       // с такой оценки присылаем уведомление
	checkPorts  = "ports"
	checkFull   = "full"
	checkVuln   = "vulns"
	checkAudit  = "audit"
	checkCancel = "stop"
)

// DevCheck это всё, что известно о портах и уязвимостях устройства.
type DevCheck struct {
	About *DeviceAbout `json:"about,omitempty"`
	Ports *PortScan    `json:"ports,omitempty"`
	Vulns *VulnScan    `json:"vulns,omitempty"`
	Audit *AuditScan   `json:"audit,omitempty"` // только по кнопке

	PortsPrev *time.Time `json:"portsPrev,omitempty"` // с какой проверкой сравнили Ports, nil: не с чем
	PortLog   []PortDiff `json:"portLog,omitempty"`   // изменения портов, новые первыми
	FullAt    *time.Time `json:"fullAt,omitempty"`    // последняя проверка всех портов TCP
}

// DevCheckStatus это ответ странице: результат и ход текущей проверки.
type DevCheckStatus struct {
	DevCheck
	Running string `json:"running,omitempty"` // ports, full, vulns, audit
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Error   string `json:"error,omitempty"` // чем кончилась последняя проверка, если неудачно
}

// CheckBrief это итог проверки для карточки устройства.
type CheckBrief struct {
	Ports     int    `json:"ports"`
	Risky     int    `json:"risky"`            // опасных открытых портов
	Opened    int    `json:"opened,omitempty"` // открылись к последней проверке
	Vulns     int    `json:"vulns"`            // совпавших по версии, без найденных по модели
	Severity  string `json:"severity,omitempty"`
	Exploited bool   `json:"exploited,omitempty"`
	Audit     int    `json:"audit,omitempty"` // небезопасных настроек
}

type checkJob struct {
	cancel context.CancelFunc
	phase  string
	total  int
	done   *atomic.Int64
}

type checkState struct {
	mu      sync.Mutex
	st      *store.Store
	allowed bool // автопроверка разрешена флагом -lan-scan
	results map[string]DevCheck
	jobs    map[string]*checkJob
	errs    map[string]string
	tried   map[string]time.Time // последняя автоматическая попытка
	autoNet map[string]bool
	homeNet string
	event   func(store.Event)
}

// initChecks загружает прошлые результаты из базы.
func (c *Collector) initChecks(st *store.Store, allowed bool, event func(store.Event)) {
	saved, err := st.DevChecks()
	logErr("проверки устройств", err)
	nets, err := st.AutoCheckNets()
	logErr("автопроверка", err)
	s := &c.checks
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st, s.allowed, s.event, s.autoNet = st, allowed, event, nets
	s.results = map[string]DevCheck{}
	for mac, b := range saved {
		var r DevCheck
		if json.Unmarshal(b, &r) == nil {
			s.results[mac] = r
		}
	}
}

// checkKey: результаты храним по MAC, потому что IP меняется.
func checkKey(d Device) string { return cmp.Or(d.MAC, d.IP) }

func (c *Collector) findDevice(ip string) (Device, error) {
	for _, d := range c.LAN().Devices {
		if d.IP != ip {
			continue
		}
		// Проверяем только соседей по своей сети, а не любой адрес из запроса.
		if a, err := netip.ParseAddr(ip); err != nil || !a.IsPrivate() || d.IsSelf {
			break
		}
		return d, nil
	}
	return Device{}, errors.New("такого устройства нет в вашей локальной сети")
}

// CheckStatus возвращает результаты и ход проверки устройства.
func (c *Collector) CheckStatus(ip string) (DevCheckStatus, error) {
	d, err := c.findDevice(ip)
	if err != nil {
		return DevCheckStatus{}, err
	}
	return c.checkStatus(checkKey(d)), nil
}

func (c *Collector) checkStatus(key string) DevCheckStatus {
	s := &c.checks
	s.mu.Lock()
	defer s.mu.Unlock()
	r := DevCheckStatus{DevCheck: s.results[key], Error: s.errs[key]}
	if j := s.jobs[key]; j != nil {
		r.Running, r.Total, r.Done = j.phase, j.total, int(j.done.Load())
	}
	return r
}

// CheckDevice запускает проверку по кнопке (ports, full, vulns, audit) или
// останавливает её (stop).
func (c *Collector) CheckDevice(ip, what string) (DevCheckStatus, error) {
	d, err := c.findDevice(ip)
	if err != nil {
		return DevCheckStatus{}, err
	}
	key := checkKey(d)
	switch what {
	case checkCancel:
		c.checks.mu.Lock()
		if j := c.checks.jobs[key]; j != nil {
			j.cancel()
		}
		c.checks.mu.Unlock()
	case checkPorts, checkFull:
		c.startCheck(d, true, what == checkFull, "", false)
	case checkVuln, checkAudit:
		p := c.checkStatus(key).Ports
		c.startCheck(d, p == nil || time.Since(p.At) > portsFresh, false, what, false)
	default:
		return DevCheckStatus{}, errors.New("неизвестная проверка")
	}
	return c.checkStatus(key), nil
}

// startCheck запускает проверку в фоне. then: что проверить после портов
// (checkVuln, checkAudit или ничего). false: устройство уже проверяется.
func (c *Collector) startCheck(d Device, ports, full bool, then string, auto bool) bool {
	s, key := &c.checks, checkKey(d)
	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	if s.jobs[key] != nil {
		s.mu.Unlock()
		cancel()
		return false
	}
	if s.jobs == nil {
		s.jobs, s.errs, s.tried = map[string]*checkJob{}, map[string]string{}, map[string]time.Time{}
	}
	if s.results == nil {
		s.results = map[string]DevCheck{}
	}
	j := &checkJob{cancel: cancel, phase: then, done: &atomic.Int64{}}
	if ports {
		j.phase = checkPorts
		if full {
			j.phase = checkFull
		}
		j.total = len(portList(full, s.results[key].Ports)) + len(udpServices)
	}
	s.jobs[key] = j
	delete(s.errs, key)
	if auto {
		s.tried[key] = time.Now()
	}
	s.mu.Unlock()

	go func() {
		defer cancel()
		err := c.runCheck(ctx, d, j, ports, full, then, auto)
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.jobs, key)
		if err != nil && ctx.Err() == nil {
			s.errs[key] = err.Error()
		}
	}()
	return true
}

func (c *Collector) runCheck(ctx context.Context, d Device, j *checkJob, ports, full bool, then string, auto bool) error {
	s, key := &c.checks, checkKey(d)
	prev := c.checkStatus(key).DevCheck
	cur := prev
	t := vulnTarget{}
	if d.FP != nil {
		t.model, t.typ = d.FP.Model, d.FP.Type
	}
	if ports {
		// Паспорт обычно собирают при открытой странице, а проверка идёт и без неё.
		// Из него нужны модель, порт UPnP и то, не принтер ли это.
		printer, upnp := d.FP != nil && d.FP.Type == "printer", 0
		c.FingerprintLAN([]Device{d})
		if fp := fingerprintOf(d.MAC); fp != nil {
			printer, upnp = printer || fp.Type == "printer", fp.upnpPort
			t.model, t.typ = cmp.Or(t.model, fp.Model), cmp.Or(t.typ, fp.Type)
		}
		list := portList(full, prev.Ports, append(prev.loggedPorts(), upnp)...)
		s.mu.Lock()
		j.total = len(list) + len(udpServices)
		s.mu.Unlock()
		res, err := scanDevicePorts(ctx, d.IP, list, prev.Ports, full, printer, j.done)
		if err != nil {
			return err
		}
		if res.Silent && prev.Ports != nil && !prev.Ports.Silent {
			return errors.New("устройство не отвечает: выключено или спит")
		}
		cur.setPorts(res)
	}
	if a := askAbout(ctx, d.IP, cur.Ports.Ports); a != nil { // спит: помним прошлый рассказ
		cur.About = a
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	c.saveCheck(key, cur)
	s.mu.Lock()
	st, event := s.st, s.event
	s.mu.Unlock()
	if ports && auto && event != nil {
		for _, e := range []*store.Event{portEvent(d, &cur), closedEvent(d, &cur)} {
			if e != nil {
				event(*e)
			}
		}
	}
	if then == "" {
		return nil
	}
	s.mu.Lock()
	j.phase, j.total = then, 0
	j.done.Store(0)
	s.mu.Unlock()
	if then == checkAudit {
		res, err := auditDevice(ctx, d.IP, cur.Ports.Ports, isPrinter(d, cur.Ports.Ports), func(total int) {
			s.mu.Lock()
			j.total = total
			s.mu.Unlock()
		}, j.done)
		if err != nil {
			return err
		}
		cur.Audit = res
		c.saveCheck(key, cur)
		return nil
	}
	t.ports, t.about = cur.Ports.Ports, cur.About
	if t.about != nil {
		t.model, t.brand = cmp.Or(t.about.Model, t.model), brandOf(t.about.Brand)
		t.typ = cmp.Or(t.about.Type, t.typ)
	}
	// Что задал человек, важнее найденного.
	t.typ = cmp.Or(c.deviceType(d.MAC), t.typ)
	if m := c.deviceModel(d.MAC); m != "" {
		t.model = m
	}
	t.brand = cmp.Or(t.brand, brandOf(t.model, d.Vendor))
	res, err := checkVulns(ctx, nvd, st, t, func(i, total int) {
		s.mu.Lock()
		j.total = total
		s.mu.Unlock()
		j.done.Store(int64(i))
	})
	if err != nil {
		return err
	}
	if res.Error != "" && prev.Vulns != nil && len(res.Checked) == 0 {
		return errors.New(res.Error) // базы нет на связи: прошлый результат полезнее пустого
	}
	cur.Vulns = res
	c.saveCheck(key, cur)
	if auto && event != nil {
		if e := vulnEvent(d, prev.Vulns, res); e != nil {
			event(*e)
		}
	}
	return nil
}

// isPrinter: принтер может напечатать любой запрос на незнакомый порт.
func isPrinter(d Device, ports []OpenPort) bool {
	fp := fingerprintOf(d.MAC)
	return d.FP != nil && d.FP.Type == "printer" || fp != nil && fp.Type == "printer" ||
		slices.ContainsFunc(ports, func(p OpenPort) bool { return p.Port == 9100 || p.Port == 515 })
}

func (c *Collector) saveCheck(key string, r DevCheck) {
	s := &c.checks
	s.mu.Lock()
	s.results[key] = r
	st := s.st
	s.mu.Unlock()
	if st == nil {
		return
	}
	b, err := json.Marshal(r)
	if err == nil {
		err = st.SaveDevCheck(key, b, time.Now())
	}
	logErr("проверка устройства", err)
}

// vulnEvent сообщает об опасных уязвимостях, которых не было в прошлый раз.
func vulnEvent(d Device, prev, cur *VulnScan) *store.Event {
	known := map[string]bool{}
	if prev != nil {
		for _, v := range prev.Vulns {
			known[v.ID] = true
		}
	}
	var fresh []Vuln
	for _, v := range cur.Vulns {
		if !v.ByModel && !known[v.ID] && (v.Exploited || v.Score >= alarmScore) {
			fresh = append(fresh, v)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	text := fmt.Sprintf("%s · %s, %s", deviceLabel(d), fresh[0].Product, fresh[0].ID)
	if n := len(fresh) - 1; n > 0 {
		text += fmt.Sprintf(" и ещё %d", n)
	}
	return &store.Event{Time: time.Now(), Kind: "vuln", Title: "Возможна опасная уязвимость", Text: text, MAC: d.MAC,
		Details: &store.EventDetails{Addr: d.IP}}
}

func (c *Collector) deviceAbout(d Device) *DeviceAbout {
	s := &c.checks
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.results[checkKey(d)].About
}

// deviceCheck: сохранённые итоги проверки устройства, nil: ещё не проверяли.
func (c *Collector) deviceCheck(d Device) *DevCheck {
	s := &c.checks
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.results[checkKey(d)]; ok {
		return &r
	}
	return nil
}

// checkBrief возвращает итог для карточки, nil: ещё не проверяли.
func (c *Collector) checkBrief(d Device) *CheckBrief {
	s := &c.checks
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.results[checkKey(d)]
	if !ok {
		return nil
	}
	b := &CheckBrief{Opened: len(r.newPorts())}
	if r.Ports != nil {
		b.Ports = len(r.Ports.Ports)
		for _, p := range r.Ports.Ports {
			if p.Risk == "bad" {
				b.Risky++
			}
		}
	}
	if r.Audit != nil {
		for _, f := range r.Audit.Findings {
			if f.Level != "info" {
				b.Audit++
			}
		}
	}
	if r.Vulns != nil {
		var top float64
		for _, v := range r.Vulns.Vulns {
			if v.ByModel {
				continue
			}
			b.Vulns++
			b.Exploited = b.Exploited || v.Exploited
			if v.Score > top {
				top, b.Severity = v.Score, v.Severity
			}
		}
	}
	return b
}

// ---------- автоматическая проверка ----------

// autoCheck возвращает, можно ли включить автопроверку в сети и включена ли она.
func (c *Collector) autoCheck(lan LANInfo) (can, on bool) {
	id := networkID(lan)
	p, err := netip.ParsePrefix(lan.Subnet)
	s := &c.checks
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st == nil || !s.allowed || id == "" || err != nil || p.Bits() < 24 { // большие сети (офис, отель) не трогаем
		return false, false
	}
	if v, ok := s.autoNet[id]; ok {
		return true, v
	}
	if s.homeNet == "" {
		s.homeNet, err = s.st.FirstNet()
		logErr("домашняя сеть", err)
	}
	return true, s.homeNet == id
}

// SetAutoCheck включает или выключает автопроверку в текущей сети.
func (c *Collector) SetAutoCheck(on bool) error {
	lan := c.LAN()
	if can, _ := c.autoCheck(lan); !can {
		return errors.New("в этой сети автоматическая проверка недоступна")
	}
	s, id := &c.checks, networkID(lan)
	if err := s.st.SetAutoCheck(id, on); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.autoNet[id] = on
	return nil
}

// autoCheckNext запускает проверку одного устройства, если пора.
func (c *Collector) autoCheckNext(lan LANInfo, now time.Time) {
	if _, on := c.autoCheck(lan); !on {
		return
	}
	s := &c.checks
	s.mu.Lock()
	d, ports, ok := s.due(lan.Devices, now)
	s.mu.Unlock()
	if ok {
		c.startCheck(d, ports, false, checkVuln, true)
	}
}

// due выбирает устройство, которое дольше всех не проверяли. Вызывать под mu.
func (s *checkState) due(devs []Device, now time.Time) (dev Device, ports, ok bool) {
	if len(s.jobs) > 0 {
		return // по одному, чтобы не нагружать сеть
	}
	var oldest time.Time
	for _, d := range devs {
		a, err := netip.ParseAddr(d.IP)
		if d.IsSelf || !d.Online || d.MAC == "" || err != nil || !a.IsPrivate() || now.Sub(s.tried[d.MAC]) < checkRetry {
			continue
		}
		r := s.results[d.MAC]
		needPorts := r.Ports == nil || now.Sub(r.Ports.At) >= checkEvery
		needVulns := r.Vulns == nil || r.Vulns.Error != "" || now.Sub(r.Vulns.At) >= checkEvery
		if !needPorts && !needVulns {
			continue
		}
		var at time.Time
		if r.Ports != nil {
			at = r.Ports.At
		}
		if !ok || at.Before(oldest) {
			dev, ports, ok, oldest = d, needPorts, true, at
		}
	}
	return
}

// stopChecks прерывает проверки: Mac перешёл в другую сеть или агент
// останавливается.
func (c *Collector) stopChecks() {
	c.checks.mu.Lock()
	defer c.checks.mu.Unlock()
	for _, j := range c.checks.jobs {
		j.cancel()
	}
}
