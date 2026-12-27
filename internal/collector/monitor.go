package collector

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

const (
	sampleEvery = 500 * time.Millisecond
	flushEvery  = 10 * time.Second
	onlineEvery = 10 * time.Second
	lanEvery    = 20 * time.Second
)

// Monitor работает всё время, пока запущен агент, даже если страницу никто
// не смотрит: пишет историю и журнал в базу и следит за событиями.
type Monitor struct {
	c       *Collector
	st      *store.Store
	lanScan bool
	ctx     context.Context // пока работает Run
	bg      sync.WaitGroup  // дописывает подробности событий

	Phone func(store.Event) // отправить событие и на телефон; ставится до Run, может быть nil
}

// NewMonitor. lanScan разрешает самому искать устройства в сети.
func NewMonitor(c *Collector, st *store.Store, lanScan bool) *Monitor {
	watchStore = st // база для записи перехвата трафика устройств
	return &Monitor{c: c, st: st, lanScan: lanScan}
}

// Run возвращается после отмены контекста, когда всё записано.
func (m *Monitor) Run(ctx context.Context) {
	m.ctx = ctx
	defer m.bg.Wait()
	names, err := m.st.DeviceNames()
	logErr("имена устройств", err)
	m.c.SetDeviceNames(names)
	auto, err := m.st.AutoNames()
	logErr("имена из DHCP", err)
	m.c.SetAutoNames(auto)
	types, err := m.st.DeviceTypes()
	logErr("типы устройств", err)
	m.c.SetDeviceTypes(types)
	wire.Rec.Setup("", func(text string) {
		m.emit(&store.Event{Time: time.Now(), Kind: "record", Title: "Долгая запись трафика", Text: text})
	})
	models, err := m.st.DeviceModels()
	logErr("модели устройств", err)
	m.c.SetDeviceModels(models)
	marks, err := m.st.DeviceMarks()
	logErr("пометки устройств", err)
	m.c.SetDeviceMarks(marks)
	m.c.initChecks(m.st, m.lanScan, func(e store.Event) { m.emit(&e) })
	defer m.c.stopChecks()
	m.c.initWiFi(m.st, func(e store.Event) { m.emit(&e) })
	var wg sync.WaitGroup
	if wifiSupported {
		wg.Go(func() {
			every(ctx, wifiEvery, func() {
				// Первый запрос будит помощника, второй забирает свежий список сетей.
				m.c.WiFi()
				select {
				case <-ctx.Done():
				case <-time.After(20 * time.Second):
					m.c.WiFi()
				}
			})
		})
	}
	wg.Go(func() { m.sample(ctx) })
	wg.Go(func() {
		var w netWatch
		every(ctx, onlineEvery, func() { m.emit(w.observe(online(ctx), time.Now())) })
	})
	if lanSupported {
		wg.Go(func() { m.watchLAN(ctx) })
	}
	wg.Go(func() { m.watchQuality(ctx) })
	wg.Go(func() { m.c.runSpeed(ctx, m.st) })
	if autostartSupported {
		wg.Go(func() {
			var w autostartWatch
			every(ctx, autostartEvery, func() {
				items, _ := readAutostart(ctx)
				for _, e := range w.check(time.Now(), items) {
					m.emit(&e)
				}
			})
		})
	}
	if sensorsSupported {
		wg.Go(func() {
			every(ctx, sensorEvery, func() {
				for _, e := range m.c.observeSensors(time.Now(), readSensors()) {
					m.emit(&e)
				}
			})
		})
	}
	wg.Go(func() {
		every(ctx, time.Hour, func() { logErr("очистка истории", m.st.Prune(time.Now())) })
	})
	wg.Go(func() {
		var w beaconWatch
		every(ctx, beaconEvery, func() {
			now := time.Now()
			starts, err := m.st.ConnStarts(now.Add(-beaconWindow))
			logErr("поиск маяков", err)
			for _, e := range w.check(now, Beacons(starts)) {
				m.emit(&e)
			}
		})
	})
	wg.Wait()
}

// every вызывает f сразу и затем каждые d.
func every(ctx context.Context, d time.Duration, f func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		f()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func logErr(what string, err error) {
	if err != nil {
		log.Printf("%s: %v", what, err)
	}
}

// emit сохраняет событие и, если правила разрешают, показывает уведомление.
func (m *Monitor) emit(e *store.Event) {
	if e == nil {
		return
	}
	id, err := m.st.InsertEvent(*e)
	logErr("событие", err)
	if err == nil && e.Details != nil && m.ctx != nil && (len(e.Details.PIDs) > 0 || e.MAC == "" && e.Details.Addr != "") {
		d := *e.Details
		m.bg.Go(func() { m.describe(id, e.Time, d) })
	}
	mode, err := NotifyMode(m.st)
	logErr("правила уведомлений", err)
	if loud(*e, m.c.deviceMark(e.MAC), mode) {
		go notify(e.Title, e.Text)
		if m.Phone != nil {
			m.Phone(*e)
		}
	}
}

// Emit сохраняет событие и показывает уведомление: для частей агента вне этого
// пакета, например для ежедневной сводки.
func (m *Monitor) Emit(e store.Event) { m.emit(&e) }

func (m *Monitor) sample(ctx context.Context) {
	s, up, sus := newSampler(), newUploadWatch(), newSuspectWatch()
	var guess guessWatch
	var web attackWatch
	lastFlush, lastErr := time.Now(), ""
	flush := func(now time.Time) {
		short := takeFinishedFlows(now)
		s.addShort(short)
		for _, e := range slices.Concat(guess.flows(now, short), web.check(now, takeHTTPAttacks())) {
			m.emit(&e)
		}
		traffic, conns := s.take(now)
		if len(traffic) > 0 {
			logErr("история трафика", m.st.AddTraffic(traffic))
		}
		if len(conns) > 0 {
			logErr("журнал соединений", m.st.SaveConns(conns))
		}
		up.add(m.c.withoutSpeedTest(s.takeUploads(), now))
		for _, e := range up.check(now, func(app string) float64 {
			v, err := m.st.TypicalUpload(app, now)
			logErr("обычная отправка", err)
			return v
		}) {
			m.emit(&e)
		}
	}
	every(ctx, sampleEvery, func() {
		conns, err := readAllConnections()
		if errors.Is(err, ErrNotSupported) {
			return
		}
		now := time.Now()
		if err == nil {
			s.add(now, conns)
			noteOwners(now, conns) // после add: он отмечает, что внутри компьютера
			for _, e := range m.c.observeStreams(now, conns) {
				m.emit(&e)
			}
			for _, e := range slices.Concat(sus.observe(now, conns), guess.conns(now, conns)) {
				m.emit(&e)
			}
			lastErr = ""
		} else if err.Error() != lastErr { // одну и ту же ошибку пишем один раз
			lastErr = err.Error()
			log.Printf("замер соединений: %v", err)
		}
		if now.Sub(lastFlush) >= flushEvery {
			lastFlush = now
			flush(now)
		}
	})
	flush(time.Now())
}

// onlineAddrs: серверы, по которым проверяем связь.
var onlineAddrs = []string{"1.1.1.1:443", "8.8.8.8:443"}

// online проверяет связь: достаточно, чтобы ответил один из адресов.
func online(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	res := make(chan bool, len(onlineAddrs))
	for _, a := range onlineAddrs {
		go func() {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", a)
			if err == nil {
				conn.Close()
			}
			res <- err == nil
		}()
	}
	for range onlineAddrs {
		if <-res {
			return true
		}
	}
	return false
}

func (m *Monitor) watchLAN(ctx context.Context) {
	w := deviceWatch{st: m.st}
	var router routerWatch
	blocked := newBlockedWatch(m.st, time.Now())
	current := ""
	every(ctx, lanEvery, func() {
		lan := m.c.LAN()
		id := networkID(lan)
		if id == "" {
			return
		}
		m.emit(router.check(time.Now(), lan)) // до смены сети: подмена тоже меняет MAC роутера
		if current != "" && id != current {
			m.c.stopChecks()
			resetLAN() // другая сеть: прежние устройства к ней не относятся
			current, blocked = id, blockedWatch{}
			m.emit(networkEvent(time.Now(), lan))
			return
		}
		current = id
		for _, e := range blocked.check(time.Now(), lan) {
			m.emit(&e)
		}
		// Большие сети (офис, отель) сами не опрашиваем.
		p, err := netip.ParsePrefix(lan.Subnet)
		if m.lanScan && err == nil && p.Bits() >= 24 {
			if wantAutoScan() {
				m.c.ScanLAN()
			}
			if lan.LastScan == nil {
				return // ждём первый поиск, чтобы запомнить всех сразу
			}
		}
		events, err := w.check(time.Now(), lan)
		logErr("устройства", err)
		for _, e := range events {
			m.emit(&e)
		}
		m.c.autoCheckNext(lan, time.Now())
	})
}

// networkEvent записывает в журнал событий переход в другую сеть.
func networkEvent(now time.Time, lan LANInfo) *store.Event {
	title := "Mac подключился к другой сети"
	if runtime.GOOS != "darwin" {
		title = "Компьютер подключился к другой сети"
	}
	for _, d := range lan.Devices {
		if d.IsRouter {
			return &store.Event{Time: now, Kind: "network", Title: title, Text: "Роутер: " + deviceLabel(d), MAC: d.MAC, Read: true}
		}
	}
	return nil
}
