package server

import (
	"cmp"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
)

// Одно событие со всем, что о нём известно: сохранённые подробности,
// устройство, порты и соединения из журнала.

const eventLinks = 200 // столько адресов и портов показываем

type eventItem struct {
	Event   store.Event       `json:"event"`
	Old     bool              `json:"old"`     // записано прошлой версией: подробности взяты из текста
	Device  *eventItemDevice  `json:"device"`  // устройство сейчас, nil: не о нём или его больше нет
	Ports   []eventPort       `json:"ports"`   // что это за порты
	Links   []store.EventLink `json:"links"`   // соединения из журнала
	Journal bool              `json:"journal"` // журнал за это время ещё хранится
}

type eventItemDevice struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Name     string `json:"name,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
	Mark     string `json:"mark,omitempty"`
	Online   bool   `json:"online"`
	IsRouter bool   `json:"isRouter,omitempty"`
	IsSelf   bool   `json:"isSelf,omitempty"`
	Guess    bool   `json:"guess,omitempty"` // нашли по адресу: тогда он мог быть у другого устройства
}

type eventPort struct {
	Port string `json:"port"` // «23» или «161/udp»
	Name string `json:"name,omitempty"`
	Desc string `json:"desc,omitempty"`
	Risk string `json:"risk,omitempty"`
}

func eventInfo(st *store.Store, lan collector.LANInfo, host func(ip string) string, id int64) (eventItem, error) {
	res := eventItem{Ports: []eventPort{}, Links: []store.EventLink{}}
	e, err := st.Event(id)
	if err != nil {
		return res, err
	}
	if e.Details == nil {
		e.Details, res.Old = oldDetails(e), true
	}
	res.Event = e
	d := e.Details
	res.Device = eventDeviceOf(lan, cmp.Or(e.MAC, d.MAC), d.Addr)

	if d.App != "" && (e.Kind == "suspicious" || e.Kind == "upload" || e.Kind == "own" || e.Kind == "stream") {
		from, to := eventSpan(e)
		res.Journal = time.Since(from) < journalKept
		addr := d.Addr
		if res.Links, err = st.EventLinks(d.App, addr, from, to, eventLinks); err != nil {
			return res, err
		}
		if d.Port != "" && addr == "" { // перебор адресов: другие порты ни при чём
			kept := res.Links[:0]
			for _, l := range res.Links {
				if l.Port == d.Port {
					kept = append(kept, l)
				}
			}
			res.Links = kept
		}
		for i := range res.Links {
			if res.Links[i].Site == "" {
				res.Links[i].Host = host(res.Links[i].Addr)
			}
		}
	}

	ports := d.Ports
	if len(ports) == 0 && d.Port != "" {
		ports = []string{d.Port}
	}
	for _, p := range ports {
		name, desc, risk := collector.PortInfo(p)
		res.Ports = append(res.Ports, eventPort{p, name, desc, risk})
	}
	return res, nil
}

const journalKept = 7 * 24 * time.Hour

// eventSpan: за какое время искать соединения. Перебор обычно продолжается и
// после уведомления, поэтому смотрим и чуть позже.
func eventSpan(e store.Event) (from, to time.Time) {
	from = e.Time.Add(-time.Minute)
	if e.Kind == "upload" || strings.HasPrefix(e.Title, "Другая копия") {
		from = e.Time.Add(-10 * time.Minute)
	}
	if f := e.Details.From; f != nil && f.Before(from) {
		from = *f
	}
	return from, e.Time.Add(5 * time.Minute)
}

func eventDeviceOf(lan collector.LANInfo, mac, addr string) *eventItemDevice {
	for _, d := range lan.Devices {
		if mac != "" && d.MAC == mac || mac == "" && addr != "" && d.IP == addr {
			return &eventItemDevice{IP: d.IP, MAC: d.MAC, Name: cmp.Or(d.Custom, d.Name, d.Hostname), Vendor: d.Vendor, Mark: d.Mark,
				Online: d.Online, IsRouter: d.IsRouter, IsSelf: d.IsSelf, Guess: mac == ""}
		}
	}
	return nil
}

// Тексты прошлых версий, которые подробностей не сохраняли.
var (
	reOldPair   = regexp.MustCompile(`^(.+) → (\S+) · `)
	reOldHosts  = regexp.MustCompile(`^(.+) · порт (\d+) · `)
	reOldUpload = regexp.MustCompile(`^(.+): \d[\d.]* [MG]B за 10 минут`)
	reOldGuess  = regexp.MustCompile(`^(\S+) → порт (\d+) `)
)

// oldDetails достаёт из текста старого события программу, адрес и порт.
func oldDetails(e store.Event) *store.EventDetails {
	d := &store.EventDetails{}
	switch e.Kind {
	case "upload":
		if m := reOldUpload.FindStringSubmatch(e.Text); m != nil {
			d.App = m[1]
		}
	case "autostart":
		d.App = collector.AutostartEventApp(e)
	case "suspicious":
		if m := reOldGuess.FindStringSubmatch(e.Text); m != nil {
			d.Addr, d.Port = m[1], m[2]
		} else if m := reOldHosts.FindStringSubmatch(e.Text); m != nil {
			d.App, d.Port = m[1], m[2]
		} else if m := reOldPair.FindStringSubmatch(e.Text); m != nil && !strings.HasPrefix(m[2], "этот") {
			d.App = m[1]
			if ap, err := netip.ParseAddrPort(m[2]); err == nil {
				d.Addr, d.Port = ap.Addr().String(), strconv.Itoa(int(ap.Port()))
			} else if a, err := netip.ParseAddr(m[2]); err == nil {
				d.Addr = a.String()
			}
			if d.App == "этот Mac" {
				d.App = ""
			}
		}
	}
	return d
}
