package collector

import (
	"context"
	"log"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"
)

// Collector раз в interval делает замер и хранит последний снимок.
type Collector struct {
	interval time.Duration

	ready chan struct{} // закрыт, когда готов первый замер

	mu       sync.RWMutex
	snapshot Snapshot

	prevTime  time.Time
	prevIface map[string]Interface
	prevProc  map[int]processCounters

	ex extras

	namesMu sync.Mutex
	names   map[string]string // MAC -> имя, которое дал пользователь
	types   map[string]string // MAC -> тип, который задал пользователь
	models  map[string]string // MAC -> модель, которую вписал пользователь
	marks   map[string]string // MAC -> пометка: доверенное или нежелательное

	speed speedState // тест скорости

	checks checkState // порты и уязвимости устройств
	guard  wifiGuard  // точки своей сети Wi-Fi и двойники

	media mediaState // камера, микрофон и аудио/видеопотоки
}

func New(interval time.Duration) *Collector {
	return &Collector{interval: interval, ready: make(chan struct{})}
}

// Run собирает данные, пока не отменят контекст.
func (c *Collector) Run(ctx context.Context) {
	c.collect()
	close(c.ready)
	t := time.NewTicker(c.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.collect()
		}
	}
}

// Snapshot возвращает последний замер. Сразу после запуска ждёт первый:
// иначе страница получила бы пустой снимок без сетевых карт.
func (c *Collector) Snapshot() Snapshot {
	<-c.ready
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.snapshot
}

func (c *Collector) collect() {
	now := time.Now()
	host, _ := os.Hostname()
	snap := Snapshot{
		Time:               now,
		Hostname:           host,
		OS:                 runtime.GOOS + "/" + runtime.GOARCH,
		IntervalSec:        c.interval.Seconds(),
		ProcessesSupported: processesSupported,
		Interfaces:         []Interface{},
		Processes:          []Process{},
	}

	dt := now.Sub(c.prevTime).Seconds()
	first := c.prevTime.IsZero() || dt <= 0

	ports := c.hardwarePorts()
	defIface, gw := readDefaultRoute()
	snap.Network = NetworkInfo{DefaultInterface: defIface, DefaultPort: ports[defIface], Gateway: gw}
	snap.WiFiSupported = wifiSupported
	snap.AgentRoot = os.Geteuid() == 0

	ifaces, err := readInterfaces()
	if err != nil {
		log.Printf("сетевые карты: %v", err)
		snap.Error = err.Error()
	}
	newIface := make(map[string]Interface, len(ifaces))
	for _, it := range ifaces {
		it.HardwarePort = ports[it.Name]
		it.Default = it.Name == defIface
		if p, ok := c.prevIface[it.Name]; ok && !first {
			it.RxBps = rate(it.BytesRecv, p.BytesRecv, dt)
			it.TxBps = rate(it.BytesSent, p.BytesSent, dt)
			it.RxPps = rate(it.PacketsRecv, p.PacketsRecv, dt)
			it.TxPps = rate(it.PacketsSent, p.PacketsSent, dt)
		}
		newIface[it.Name] = it
		snap.Interfaces = append(snap.Interfaces, it)
	}

	procs, err := readProcessCounters()
	if err != nil && err != ErrNotSupported {
		log.Printf("процессы: %v", err)
		snap.Error = err.Error()
	}
	newProc := make(map[int]processCounters, len(procs))
	for _, pc := range procs {
		p := Process{
			PID: pc.PID, Name: pc.Name, App: pc.App, Path: pc.Path,
			BytesIn: pc.BytesIn, BytesOut: pc.BytesOut,
			PacketsIn: pc.PacketsIn, PacketsOut: pc.PacketsOut,
		}
		if prev, ok := c.prevProc[pc.PID]; ok && !first {
			p.RxBps = rate(pc.BytesIn, prev.BytesIn, dt)
			p.TxBps = rate(pc.BytesOut, prev.BytesOut, dt)
			p.RxPps = rate(pc.PacketsIn, prev.PacketsIn, dt)
			p.TxPps = rate(pc.PacketsOut, prev.PacketsOut, dt)
		}
		newProc[pc.PID] = pc
		// Процессы без какого-либо трафика не показываем.
		if p.BytesIn == 0 && p.BytesOut == 0 {
			continue
		}
		snap.Processes = append(snap.Processes, p)
	}
	sort.Slice(snap.Processes, func(i, j int) bool {
		a, b := snap.Processes[i], snap.Processes[j]
		ra, rb := a.RxBps+a.TxBps, b.RxBps+b.TxBps
		if ra != rb {
			return ra > rb
		}
		return a.BytesIn+a.BytesOut > b.BytesIn+b.BytesOut
	})

	c.prevTime, c.prevIface, c.prevProc = now, newIface, newProc

	c.mu.Lock()
	c.snapshot = snap
	c.mu.Unlock()
}

// rate считает скорость; если счётчик сбросился, возвращает 0.
func rate(cur, prev uint64, dt float64) float64 {
	if cur < prev || dt <= 0 {
		return 0
	}
	return float64(cur-prev) / dt
}
