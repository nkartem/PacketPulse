package collector

import (
	"context"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Проверка известных UDP-сервисов. Открытый UDP-порт молчит, пока не получит
// понятный ему запрос, поэтому каждому сервису шлём свой: безобидный вопрос,
// который ничего не меняет и не содержит паролей. Ответ: порт открыт. Отказ
// (ICMP): закрыт. Молчание ничего не доказывает, так странице и говорим.

// UDPScan это итог проверки UDP. Открытые порты лежат в PortScan.Ports.
type UDPScan struct {
	Checked int   `json:"checked"`
	Closed  int   `json:"closed"`
	Silent  []int `json:"silent"` // не ответили: закрыты брандмауэром или не поняли запрос
}

type udpService struct {
	port       int
	name, desc string
	risk       string
	query      []byte
	anyPort    bool                // отвечает с другого порта
	banner     func([]byte) string // что показать из ответа
}

var udpServices = []udpService{
	{port: 53, name: "DNS", desc: "Превращает имена сайтов в адреса. Обычно работает на роутере.", query: dnsQuery("version.bind.", dnsmessage.TypeTXT, dnsmessage.ClassCHAOS), banner: dnsText},
	{port: 69, name: "TFTP", desc: "Передача файлов без пароля, обычно для прошивки устройств.", risk: "warn", query: []byte("\x00\x01packetpulse-check\x00octet\x00"), anyPort: true},
	{port: 111, name: "RPC (portmapper)", desc: "Служебный сервис Linux для сетевых папок NFS.", risk: "warn", query: rpcNull()},
	{port: 123, name: "Точное время (NTP)", desc: "Сообщает другим устройствам точное время.", query: append([]byte{0x23}, make([]byte, 47)...)},
	{port: 137, name: "Имена NetBIOS", desc: "Сообщает имя компьютера в старых сетях Windows.", query: netbiosQuery()},
	{port: 161, name: "SNMP", desc: "Наблюдение за устройством и его настройка по сети. Старые версии работают без шифрования, а пароль часто стоит заводской.", risk: "warn", query: snmpDiscovery},
	{port: 443, name: "Веб-страница (HTTP/3)", desc: "Страница настроек или сайт с шифрованием.", query: quicProbe()},
	{port: 500, name: "VPN (IPsec)", desc: "Принимает защищённые VPN-подключения.", query: ikeProbe()},
	{port: 1194, name: "VPN (OpenVPN)", desc: "Принимает защищённые VPN-подключения.", query: []byte("\x38PktPulse\x00\x00\x00\x00\x00")},
	{port: 1434, name: "Обнаружение SQL Server", desc: "Сообщает всем в сети, какие базы данных Microsoft есть на компьютере.", risk: "warn", query: []byte{2}, banner: sqlBanner},
	{port: 1900, name: "UPnP", desc: "Устройства находят друг друга, а программы сами открывают порты на роутере.", risk: "warn", anyPort: true, banner: headerBanner,
		query: []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")},
	{port: 3478, name: "STUN", desc: "Помогает звонкам и играм соединяться через роутер.", query: []byte("\x00\x01\x00\x00\x21\x12\xa4\x42PacketPulse!")},
	{port: 3702, name: "Обнаружение устройств (WS-Discovery)", desc: "Так находят друг друга камеры, принтеры и компьютеры Windows.", anyPort: true,
		query: []byte(`<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action><a:MessageID>uuid:5061636b-6574-4075-8c73-650000000001</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header><s:Body><d:Probe/></s:Body></s:Envelope>`)},
	{port: 5060, name: "IP-телефония (SIP)", desc: "Звонки через интернет.", banner: headerBanner, // OPTIONS только спрашивает о возможностях, телефон не звонит
		query: []byte("OPTIONS sip:check@packetpulse.invalid SIP/2.0\r\nVia: SIP/2.0/UDP packetpulse.invalid;branch=z9hG4bKpp1;rport\r\nMax-Forwards: 0\r\nFrom: <sip:check@packetpulse.invalid>;tag=pp1\r\nTo: <sip:check@packetpulse.invalid>\r\nCall-ID: pp1@packetpulse.invalid\r\nCSeq: 1 OPTIONS\r\nContact: <sip:check@packetpulse.invalid>\r\nContent-Length: 0\r\n\r\n")},
	{port: 5351, name: "Открытие портов (NAT-PMP)", desc: "Через него программы сами открывают порты на роутере.", risk: "warn", query: []byte{0, 0}},
	{port: 5353, name: "Bonjour (mDNS)", desc: "Устройство сообщает соседям своё имя и сервисы, например AirPlay или печать.", query: dnsQuery("_services._dns-sd._udp.local.", dnsmessage.TypePTR, dnsmessage.ClassINET)},
	{port: 5683, name: "Умный дом (CoAP)", desc: "Управление датчиками и лампами. Проверьте, что оно защищено.", risk: "warn", query: []byte("\x40\x01\x50\x50\xbb.well-known\x04core")},
	{port: 10001, name: "Обнаружение Ubiquiti", desc: "Сообщает всем в сети модель и прошивку устройства Ubiquiti.", risk: "warn", query: []byte{1, 0, 0, 0}},
}

const (
	udpOpen = iota
	udpClosed
	udpSilent
)

const udpTimeout = time.Second

// scanUDP опрашивает все известные UDP-сервисы.
func scanUDP(ctx context.Context, ip string, services []udpService, done *atomic.Int64) ([]OpenPort, *UDPScan) {
	type result struct {
		state int
		reply []byte
	}
	results := make([]result, len(services))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, s := range services {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i].state, results[i].reply = askUDP(ctx, ip, s)
			done.Add(1)
		})
	}
	wg.Wait()
	open, sum := []OpenPort{}, &UDPScan{Checked: len(services), Silent: []int{}}
	for i, s := range services {
		switch results[i].state {
		case udpClosed:
			sum.Closed++
		case udpSilent:
			sum.Silent = append(sum.Silent, s.port)
		case udpOpen:
			p := OpenPort{Port: s.port, Proto: "udp", Name: s.name, Desc: s.desc, Risk: s.risk}
			if s.banner != nil {
				text := s.banner(results[i].reply)
				p.Banner, p.Products = cleanBanner(text), findProducts(text)
			}
			open = append(open, p)
		}
	}
	return open, sum
}

// askUDP шлёт запрос дважды: пакет UDP может потеряться.
func askUDP(ctx context.Context, ip string, s udpService) (int, []byte) {
	for range 2 {
		if ctx.Err() != nil {
			break
		}
		if reply, err := udpAsk(ctx, ip, s); err == nil {
			return udpOpen, reply
		} else if errors.Is(err, syscall.ECONNREFUSED) {
			return udpClosed, nil
		}
	}
	return udpSilent, nil
}

func udpAsk(ctx context.Context, ip string, s udpService) ([]byte, error) {
	buf := make([]byte, 4096)
	// Соединённый сокет узнаёт об отказе (ICMP), но слышит только этот порт.
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(ip, strconv.Itoa(s.port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(udpTimeout))
	if _, err := conn.Write(s.query); err != nil {
		return nil, err
	}
	n, err := conn.Read(buf)
	if err == nil || !s.anyPort || errors.Is(err, syscall.ECONNREFUSED) {
		return buf[:n], err
	}
	pc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	dst, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, err
	}
	pc.SetDeadline(time.Now().Add(udpTimeout))
	if _, err := pc.WriteToUDPAddrPort(s.query, netip.AddrPortFrom(dst, uint16(s.port))); err != nil {
		return nil, err
	}
	for {
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return nil, err
		}
		if from.Addr().Unmap() == dst { // ответы других устройств не считаем
			return buf[:n], nil
		}
	}
}

// ---------- запросы ----------

func dnsQuery(name string, typ dnsmessage.Type, class dnsmessage.Class) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x5050},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: class}}}
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

// rpcNull: пустой вызов portmapper, который только подтверждает, что он есть.
func rpcNull() []byte {
	var b []byte
	for _, v := range []uint32{0x50505050, 0, 2, 100000, 2, 0, 0, 0, 0, 0} {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

// netbiosQuery: запрос статуса узла к имени «*».
func netbiosQuery() []byte {
	b := []byte{0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 'C', 'K'}
	b = append(b, strings.Repeat("A", 30)...)
	return append(b, 0, 0, 0x21, 0, 1)
}

// snmpDiscovery: вопрос SNMPv3 «кто ты», на него отвечают без пароля.
// Заводской пароль public не пробуем: паролей мы не подбираем.
var snmpDiscovery = func() []byte {
	type header struct {
		ID, Size int
		Flags    []byte
		Model    int
	}
	type security struct {
		Engine                     []byte
		Boots, Time                int
		User, AuthParam, PrivParam []byte
	}
	type pdu struct {
		ID, Status, Index int
		Vars              []asn1.RawValue
	}
	type scoped struct {
		Engine, Name []byte
		PDU          pdu `asn1:"tag:0"`
	}
	must := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			panic(err)
		}
		return b
	}
	none := []byte{}
	return must(struct {
		Version int
		Header  header
		Sec     []byte
		Data    scoped
	}{3, header{0x5050, 65507, []byte{4}, 3}, must(security{none, 0, 0, none, none, none}),
		scoped{none, none, pdu{0x5051, 0, 0, []asn1.RawValue{}}}})
}()

// quicProbe: пакет с несуществующей версией. Сервер HTTP/3 отвечает списком
// версий, которые знает. Короче 1200 байт такие пакеты не принимают.
func quicProbe() []byte {
	b := append([]byte("\xc0\x1a\x2a\x3a\x4a\x08PktPulse\x08PktPulse"), make([]byte, 1200)...)
	return b[:1200]
}

// ikeProbe: начало переговоров IPsec (IKEv1, main mode) с одним предложением.
func ikeProbe() []byte {
	transform := []byte{0, 0, 0, 32, 1, 1, 0, 0,
		0x80, 1, 0, 5, 0x80, 2, 0, 2, 0x80, 3, 0, 1, 0x80, 4, 0, 2, 0x80, 11, 0, 1, 0x80, 12, 0x0e, 0x10}
	proposal := append([]byte{0, 0, 0, 40, 1, 1, 0, 1}, transform...)
	sa := append([]byte{0, 0, 0, 52, 0, 0, 0, 1, 0, 0, 0, 1}, proposal...)
	head := append([]byte("PktPulse"), make([]byte, 8)...)
	head = append(head, 1, 0x10, 2, 0, 0, 0, 0, 0, 0, 0, 0, 80)
	return append(head, sa...)
}

// ---------- что показать из ответа ----------

func dnsText(b []byte) string {
	var m dnsmessage.Message
	if m.Unpack(b) != nil {
		return ""
	}
	for _, a := range m.Answers {
		if t, ok := a.Body.(*dnsmessage.TXTResource); ok {
			return strings.Join(t.TXT, " ")
		}
	}
	return ""
}

var reServerHeader = regexp.MustCompile(`(?im)^(?:server|user-agent):[ \t]*(.*)$`)

func headerBanner(b []byte) string {
	if m := reServerHeader.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

// sqlBanner: перед текстом идут байт типа и длина.
func sqlBanner(b []byte) string {
	if len(b) < 3 {
		return ""
	}
	return string(b[3:])
}
