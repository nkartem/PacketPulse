package collector

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Сетевые карты, маршрут и соседи по сети: /sys/class/net, /proc и netlink.
// Внешние программы (ip, ping) не нужны: в образе Docker их нет.

const sysNet = "/sys/class/net"

const selfVendor = "этот компьютер"

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func readLine(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

// ifaceKind определяет вид карты по каталогу /sys/class/net/<имя>.
// physical: за картой стоит настоящее устройство.
func ifaceKind(root, name string) (port string, physical bool) {
	dir := filepath.Join(root, name)
	devtype := ""
	for line := range strings.Lines(readLine(filepath.Join(dir, "uevent")) + "\n") {
		if v, ok := strings.CutPrefix(line, "DEVTYPE="); ok {
			devtype = strings.TrimSpace(v)
		}
	}
	physical = exists(filepath.Join(dir, "device"))
	switch {
	case name == "lo":
		return "", false
	case devtype == "wlan" || exists(filepath.Join(dir, "wireless")) || exists(filepath.Join(dir, "phy80211")):
		return "Wi-Fi", physical
	case strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-"):
		return "Docker", false
	case devtype == "bridge" || exists(filepath.Join(dir, "bridge")):
		return "Bridge", false
	case devtype == "wireguard":
		return "WireGuard", false
	case devtype == "vlan":
		return "VLAN", false
	case devtype == "bond":
		return "Bond", false
	case exists(filepath.Join(dir, "tun_flags")):
		return "TUN/TAP", false
	case strings.HasPrefix(name, "veth"):
		return "veth", false
	case devtype == "wwan":
		return "WWAN", physical
	case physical:
		return "Ethernet", true
	}
	return "", false
}

func readHardwarePorts() (ports map[string]string, macs map[string]string) {
	ports, macs = map[string]string{}, map[string]string{}
	entries, _ := os.ReadDir(sysNet)
	for _, e := range entries {
		if port, _ := ifaceKind(sysNet, e.Name()); port != "" {
			ports[e.Name()] = port
		}
		macs[e.Name()] = readLine(filepath.Join(sysNet, e.Name(), "address"))
	}
	return ports, macs
}

// readDefaultRoute спрашивает у ядра, как бы ушёл пакет в интернет, ничего не
// отправляя. В /proc/net/route только главная таблица, а VPN и Docker Desktop
// держат маршрут в отдельной.
func readDefaultRoute() (iface, gateway string) {
	ne := binary.NativeEndian
	body := make([]byte, unix.SizeofRtMsg)
	body[0], body[1] = unix.AF_INET, 32
	body = ne.AppendUint16(body, 8)
	body = ne.AppendUint16(body, unix.RTA_DST)
	body = append(body, net.ParseIP(pingInternet).To4()...)
	err := netlinkAsk(unix.NETLINK_ROUTE, unix.RTM_GETROUTE, 0, body, func(typ uint16, b []byte) bool {
		if typ == unix.RTM_NEWROUTE {
			var index int
			index, gateway = parseRoute(b)
			if ifc, err := net.InterfaceByIndex(index); err == nil {
				iface = ifc.Name
			}
		}
		return false
	})
	if err != nil || iface == "" || iface == "lo" {
		return "", "" // сети нет
	}
	return iface, gateway
}

// parseRoute разбирает struct rtmsg. У VPN шлюза может не быть.
func parseRoute(b []byte) (ifindex int, gateway string) {
	if len(b) < unix.SizeofRtMsg || b[0] != unix.AF_INET {
		return 0, ""
	}
	for typ, v := range netlinkAttrs(b[unix.SizeofRtMsg:]) {
		switch {
		case typ == unix.RTA_OIF && len(v) == 4:
			ifindex = int(binary.NativeEndian.Uint32(v))
		case typ == unix.RTA_GATEWAY && len(v) == 4:
			gateway = netip.AddrFrom4([4]byte(v)).String()
		}
	}
	return ifindex, gateway
}

// ---------- соседи по сети ----------

// neighFresh: сколько верим записи, которую ядро не перепроверяло. Поиск
// устройств (scanEvery) заставляет ядро проверить все, поэтому ушедшее
// устройство пропадёт раньше.
const neighFresh = scanEvery + time.Minute

type neigh struct {
	ip      netip.Addr
	mac     net.HardwareAddr
	ifindex int
	state   uint16
	age     time.Duration // сколько назад запись подтвердили или изменили
}

// readARPTable возвращает [ip, mac, интерфейс, "permanent" или ""]. Контейнеры
// и виртуальные машины за мостами Docker и libvirt устройствами сети не
// считаем: берём соседей настоящих карт и той, через которую идёт интернет.
func readARPTable(context.Context) ([][4]string, error) {
	def, _ := readDefaultRoute()
	links, use := linkNames(), map[string]bool{def: def != ""}
	var res [][4]string
	req := make([]byte, unix.SizeofNdMsg)
	req[0] = unix.AF_INET
	err := netlinkAsk(unix.NETLINK_ROUTE, unix.RTM_GETNEIGH, unix.NLM_F_DUMP, req, func(typ uint16, b []byte) bool {
		n, ok := parseNeigh(b)
		if typ != unix.RTM_NEWNEIGH || !ok || !n.alive() {
			return true
		}
		name := links[n.ifindex]
		if _, known := use[name]; !known {
			_, use[name] = ifaceKind(sysNet, name)
		}
		if !use[name] {
			return true
		}
		perm := ""
		if n.state&unix.NUD_PERMANENT != 0 {
			perm = "permanent"
		}
		res = append(res, [4]string{n.ip.String(), n.mac.String(), name, perm})
		return true
	})
	return res, err
}

func (n neigh) alive() bool {
	if n.state&(unix.NUD_REACHABLE|unix.NUD_PERMANENT) != 0 {
		return true
	}
	return n.state&(unix.NUD_STALE|unix.NUD_DELAY|unix.NUD_PROBE) != 0 && n.age < neighFresh
}

// parseNeigh разбирает struct ndmsg и её атрибуты.
func parseNeigh(b []byte) (n neigh, ok bool) {
	ne := binary.NativeEndian
	if len(b) < unix.SizeofNdMsg || b[0] != unix.AF_INET {
		return n, false
	}
	n.ifindex, n.state = int(ne.Uint32(b[4:])), ne.Uint16(b[8:])
	for typ, v := range netlinkAttrs(b[unix.SizeofNdMsg:]) {
		switch typ {
		case unix.NDA_DST:
			n.ip, _ = netip.AddrFromSlice(v)
		case unix.NDA_LLADDR:
			n.mac = slices.Clone(v)
		case unix.NDA_CACHEINFO: // confirmed, used, updated, refcnt в сотых долях секунды
			if len(v) >= 12 {
				n.age = time.Duration(min(ne.Uint32(v), ne.Uint32(v[8:]))) * 10 * time.Millisecond
			}
		}
	}
	return n, n.ip.Is4() && len(n.mac) == 6
}

// gatewayNet: маска карты и серверы DNS из resolv.conf. Адрес DHCP-сервера
// каждая программа настройки сети хранит по-своему, его пока не читаем.
func gatewayNet(_ context.Context, iface string) (mask, dhcp string, dns []string) {
	if ifc, err := net.InterfaceByName(iface); err == nil {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				mask = net.IP(n.Mask).String()
				break
			}
		}
	}
	b, _ := os.ReadFile("/etc/resolv.conf")
	return mask, "", parseResolv(string(b))
}

func parseResolv(s string) (dns []string) {
	for line := range strings.Lines(s) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" && !slices.Contains(dns, f[1]) {
			dns = append(dns, f[1])
		}
	}
	return dns
}

func pingStats(ctx context.Context, ip string) (sent, recv int, lo, avg, hi float64) {
	sum := 0.0
	for range 4 {
		rtt, ok, err := ping(ctx, ip, 700*time.Millisecond)
		if err != nil {
			break // запрос не ушёл: это не потеря
		}
		sent++
		if !ok {
			continue
		}
		ms := float64(rtt) / float64(time.Millisecond)
		if recv == 0 || ms < lo {
			lo = ms
		}
		hi = max(hi, ms)
		sum += ms
		recv++
	}
	if recv > 0 {
		avg = sum / float64(recv)
	}
	return sent, recv, lo, avg, hi
}

// ---------- окно сетевой карты ----------

// IfaceDetail собирает сведения о карте из /sys/class/net и программы, которые
// сейчас через неё работают.
func (c *Collector) IfaceDetail(name string) IfaceDetail {
	d := IfaceDetail{Supported: true, Name: name, Members: []string{}, Agents: []string{}, Addrs: []string{}, Owners: []IfaceOwner{}, Users: []IfaceUser{}}
	all := c.Snapshot().Interfaces
	i := slices.IndexFunc(all, func(it Interface) bool { return it.Name == name })
	if i < 0 { // имя приходит со страницы: дальше оно становится частью пути
		d.Error = "нет такой сетевой карты"
		return d
	}
	it := all[i]
	d.HardwarePort, d.Addrs, d.MAC, d.MTU, d.Flags = it.HardwarePort, it.Addrs, it.MAC, strconv.Itoa(it.MTU), strings.Join(it.Flags, ",")
	port, physical := ifaceKind(sysNet, name)
	k := describeLinuxIface(name, port, physical)
	d.Title, d.Kind, d.Description, d.CreatedBy = k.title, k.kind, k.desc, k.by

	dir := filepath.Join(sysNet, name)
	if speed, err := strconv.Atoi(readLine(filepath.Join(dir, "speed"))); err == nil && speed > 0 {
		d.Media = strings.TrimSpace(fmt.Sprintf("%d Mbit/s %s", speed, strings.ReplaceAll(readLine(filepath.Join(dir, "duplex")), "unknown", "")))
	}
	if link, err := os.Readlink(filepath.Join(dir, "brport", "bridge")); err == nil {
		d.Parent = filepath.Base(link)
	}
	members, _ := os.ReadDir(filepath.Join(dir, "brif"))
	for _, m := range members {
		d.Members = append(d.Members, m.Name())
	}

	conns, _ := readAllConnections()
	users := map[int]*IfaceUser{}
	for _, cn := range conns {
		if cn.Interface != name {
			continue
		}
		u := users[cn.PID]
		if u == nil {
			u = &IfaceUser{Process: cn.Process, PID: cn.PID}
			users[cn.PID] = u
		}
		u.Conns++
		u.BytesIn += cn.BytesIn
		u.BytesOut += cn.BytesOut
	}
	for _, u := range users {
		d.Users = append(d.Users, *u)
	}
	slices.SortFunc(d.Users, func(a, b IfaceUser) int {
		return cmp.Or(cmp.Compare(b.BytesIn+b.BytesOut, a.BytesIn+a.BytesOut), cmp.Compare(a.PID, b.PID))
	})
	return d
}

func describeLinuxIface(name, port string, physical bool) ifaceKnown {
	switch {
	case name == "lo":
		return ifaceKnown{"Loopback (петля)", "loopback", "Виртуальная карта для связи программ внутри этого компьютера (адрес 127.0.0.1). Пакеты никуда из него не уходят.", "ядро Linux, есть всегда", false}
	case port == "Wi-Fi":
		return ifaceKnown{"Wi-Fi адаптер", "physical", "Беспроводной адаптер. Через него компьютер подключается к сети Wi-Fi.", "драйвер Linux (железо)", false}
	case port == "WWAN":
		return ifaceKnown{"Мобильный модем", "physical", "Интернет через сотовую сеть: встроенный или USB-модем.", "драйвер Linux (железо)", false}
	case port == "Docker":
		return ifaceKnown{"Мост Docker", "virtual", "Виртуальный мост, который соединяет контейнеры Docker между собой и с сетью компьютера.", "Docker", false}
	case port == "veth":
		return ifaceKnown{"Кабель контейнера (veth)", "virtual", "Виртуальный кабель: один его конец здесь, другой внутри контейнера.", "Docker или другая программа с контейнерами", false}
	case port == "Bridge":
		return ifaceKnown{"Сетевой мост", "virtual", "Виртуальный мост: объединяет несколько карт в одну сеть. Его создают программы виртуализации (например, libvirt) или настройки сети.", "программа виртуализации или настройки сети", false}
	case port == "WireGuard":
		return ifaceKnown{"Туннель WireGuard", "tunnel", "VPN по протоколу WireGuard: пакеты шифруются и уходят на другой конец туннеля.", "WireGuard", false}
	case port == "TUN/TAP":
		return ifaceKnown{"Туннель TUN/TAP", "tunnel", "Виртуальная карта, пакеты из которой забирает программа: обычно VPN-клиент или виртуальная машина.", "программа, чаще всего VPN", false}
	case port == "VLAN":
		return ifaceKnown{"Карта VLAN", "virtual", "Отдельная виртуальная сеть поверх другой карты.", "настройки сети", false}
	case port == "Bond":
		return ifaceKnown{"Объединённые карты (bond)", "virtual", "Несколько карт работают как одна: быстрее или надёжнее.", "настройки сети", false}
	case physical:
		return ifaceKnown{"Ethernet-адаптер", "physical", "Проводная сетевая карта: встроенная или USB-адаптер. В виртуальной машине это её карта.", "драйвер Linux (железо)", false}
	}
	return ifaceKnown{"Виртуальная карта", "virtual", "Карту создала программа или настройки сети. Готового описания для неё нет.", "неизвестно", false}
}
