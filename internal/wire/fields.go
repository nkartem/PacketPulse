package wire

import "sort"

// FieldInfo: поля и протоколы, которые понимает фильтр, с пояснением.
// Тест fields_test.go проверяет, что здесь есть каждое поле разборщика.
var FieldInfo = map[string]string{
	"frame": "Кадр целиком (для contains)", "frame.number": "Номер пакета", "frame.len": "Длина на проводе",
	"frame.cap_len": "Сколько байт захвачено", "frame.interface_name": "Сетевая карта", "frame.protocols": "Протоколы в кадре",
	"frame.time_relative": "Секунды с начала захвата", "_ws.malformed": "Повреждённый пакет",

	"eth": "Ethernet", "eth.addr": "MAC отправителя или получателя", "eth.src": "MAC отправителя", "eth.dst": "MAC получателя", "eth.type": "Тип содержимого Ethernet",
	"vlan": "VLAN 802.1Q", "vlan.id": "Номер VLAN", "vlan.priority": "Приоритет VLAN", "vlan.etype": "Тип содержимого VLAN",
	"null": "Loopback (внутри компьютера)", "null.family": "Семейство адресов loopback",
	"pktap": "PKTAP (macOS: программа у каждого пакета)", "pktap.pid": "PID программы", "pktap.cmdname": "Имя программы",
	"pktap.epid": "PID программы, по чьей просьбе", "pktap.ecmdname": "Программа, по чьей просьбе", "pktap.ifname": "Интерфейс из PKTAP",
	"pktap.dlt": "Тип кадра под PKTAP", "pktap.hdrlen": "Длина заголовка PKTAP",
	"sll": "Linux cooked capture", "sll.src.eth": "Адрес отправителя SLL", "sll.etype": "Протокол SLL",

	"arp": "ARP", "arp.opcode": "ARP: 1 запрос, 2 ответ", "arp.src.hw_mac": "ARP: MAC отправителя", "arp.src.proto_ipv4": "ARP: IP отправителя",
	"arp.dst.hw_mac": "ARP: MAC получателя", "arp.dst.proto_ipv4": "ARP: IP получателя", "arp.hw.type": "ARP: тип оборудования",
	"arp.proto.type": "ARP: тип протокола", "arp.hw.size": "ARP: длина адреса оборудования", "arp.proto.size": "ARP: длина адреса протокола",

	"ip": "IPv4", "ip.addr": "IPv4 отправителя или получателя", "ip.src": "IPv4 отправителя", "ip.dst": "IPv4 получателя",
	"ip.ttl": "Время жизни IPv4 (TTL)", "ip.proto": "Протокол внутри IPv4 (6 TCP, 17 UDP)", "ip.len": "Общая длина IPv4",
	"ip.id": "Идентификатор IPv4", "ip.flags": "Флаги IPv4", "ip.flags.df": "IPv4: не дробить", "ip.flags.mf": "IPv4: будут ещё фрагменты",
	"ip.frag_offset": "Смещение фрагмента IPv4", "ip.hdr_len": "Длина заголовка IPv4", "ip.version": "Версия IP",
	"ip.dsfield.dscp": "Приоритет IPv4 (DSCP)", "ip.dsfield.ecn": "ECN IPv4", "ip.checksum": "Контрольная сумма IPv4",

	"ipv6": "IPv6", "ipv6.addr": "IPv6 отправителя или получателя", "ipv6.src": "IPv6 отправителя", "ipv6.dst": "IPv6 получателя",
	"ipv6.hlim": "Hop limit IPv6", "ipv6.nxt": "Следующий заголовок IPv6", "ipv6.plen": "Длина данных IPv6", "ipv6.flow": "Метка потока IPv6",
	"ipv6.tclass": "Класс трафика IPv6", "ipv6.version": "Версия IPv6", "ipv6.fragment.offset": "Смещение фрагмента IPv6",

	"icmp": "ICMP (ping и ошибки)", "icmp.type": "Тип ICMP (8 запрос ping, 0 ответ)", "icmp.code": "Код ICMP", "icmp.ident": "Идентификатор ping",
	"icmp.seq": "Номер ping", "icmp.checksum": "Контрольная сумма ICMP",
	"icmpv6": "ICMPv6", "icmpv6.type": "Тип ICMPv6", "icmpv6.code": "Код ICMPv6", "icmpv6.checksum": "Контрольная сумма ICMPv6",
	"icmpv6.echo.identifier": "Идентификатор ping IPv6", "icmpv6.echo.sequence_number": "Номер ping IPv6", "icmpv6.nd.target_address": "Адрес в поиске соседа",
	"igmp": "IGMP (группы рассылки)", "igmp.type": "Тип IGMP", "igmp.maddr": "Группа IGMP",
	"esp": "ESP (IPsec)", "esp.spi": "SPI ESP", "esp.sequence": "Номер ESP",

	"tcp": "TCP", "tcp.port": "Порт TCP отправителя или получателя", "tcp.srcport": "Порт TCP отправителя", "tcp.dstport": "Порт TCP получателя",
	"tcp.stream": "Номер TCP-потока", "tcp.seq": "Номер последовательности TCP", "tcp.ack": "Номер подтверждения TCP", "tcp.len": "Длина данных TCP",
	"tcp.hdr_len": "Длина заголовка TCP", "tcp.flags": "Флаги TCP числом", "tcp.flags.syn": "Флаг SYN", "tcp.flags.ack": "Флаг ACK",
	"tcp.flags.fin": "Флаг FIN", "tcp.flags.reset": "Флаг RST", "tcp.flags.push": "Флаг PSH", "tcp.flags.urg": "Флаг URG",
	"tcp.flags.ece": "Флаг ECE", "tcp.flags.cwr": "Флаг CWR", "tcp.window_size_value": "Окно TCP", "tcp.checksum": "Контрольная сумма TCP",
	"tcp.urgent_pointer": "Указатель срочности TCP", "tcp.options.mss_val": "MSS", "tcp.options.wscale.shift": "Масштаб окна TCP",
	"tcp.options.timestamp.tsval": "Метка времени TCP", "tcp.payload": "Данные TCP (для contains)",

	"udp": "UDP", "udp.port": "Порт UDP отправителя или получателя", "udp.srcport": "Порт UDP отправителя", "udp.dstport": "Порт UDP получателя",
	"udp.stream": "Номер UDP-потока", "udp.length": "Длина UDP", "udp.checksum": "Контрольная сумма UDP", "udp.payload": "Данные UDP (для contains)",

	"dns": "DNS", "mdns": "mDNS (имена в локальной сети)", "llmnr": "LLMNR (имена в локальной сети)",
	"dns.id": "ID запроса DNS", "dns.flags": "Флаги DNS", "dns.flags.response": "DNS: 0 запрос, 1 ответ", "dns.flags.opcode": "Операция DNS",
	"dns.flags.rcode": "Код ответа DNS (3 — нет такого имени)", "dns.qry.name": "Имя в вопросе DNS", "dns.qry.type": "Тип вопроса DNS (1 A, 28 AAAA)",
	"dns.resp.name": "Имя в ответе DNS", "dns.resp.type": "Тип записи DNS", "dns.resp.ttl": "TTL записи DNS", "dns.a": "Адрес IPv4 в ответе DNS",
	"dns.aaaa": "Адрес IPv6 в ответе DNS", "dns.cname": "CNAME в ответе DNS", "dns.ns": "Сервер имён в ответе DNS", "dns.ptr.domain_name": "Имя в записи PTR",
	"dns.mx.mail_exchange": "Почтовый сервер (MX)", "dns.txt": "Текст записи TXT", "dns.srv.target": "Узел записи SRV", "dns.srv.port": "Порт записи SRV",
	"dns.count.queries": "Число вопросов DNS", "dns.count.answers": "Число ответов DNS", "dns.count.auth_rr": "Число записей о серверах DNS",
	"dns.count.add_rr": "Число дополнительных записей DNS", "dns.length": "Длина сообщения DNS по TCP",

	"http": "HTTP", "ssdp": "SSDP (поиск устройств)", "http.request": "Запрос HTTP", "http.response": "Ответ HTTP",
	"http.request.method": "Метод HTTP (GET, POST…)", "http.request.uri": "Адрес запроса HTTP", "http.request.version": "Версия HTTP в запросе",
	"http.response.code": "Код ответа HTTP (200, 404…)", "http.response.phrase": "Пояснение к коду HTTP", "http.response.version": "Версия HTTP в ответе",
	"http.host": "Заголовок Host", "http.user_agent": "Заголовок User-Agent", "http.content_type": "Заголовок Content-Type",
	"http.content_length": "Заголовок Content-Length", "http.server": "Заголовок Server", "http.location": "Заголовок Location",
	"http.referer": "Заголовок Referer", "http.cookie": "Заголовок Cookie", "http.set_cookie": "Заголовок Set-Cookie", "http.accept": "Заголовок Accept",
	"http.connection": "Заголовок Connection", "http.authorization": "Заголовок Authorization", "http.upgrade": "Заголовок Upgrade",
	"http.file_data": "Тело HTTP", "ssdp.st": "SSDP: что ищут (ST)", "ssdp.nt": "SSDP: тип уведомления (NT)", "ssdp.usn": "SSDP: имя устройства (USN)",

	"tls": "TLS", "tls.record.content_type": "Тип записи TLS (22 рукопожатие, 23 данные)", "tls.record.version": "Версия записи TLS",
	"tls.record.length": "Длина записи TLS", "tls.handshake.type": "Тип сообщения рукопожатия (1 Client Hello)", "tls.handshake.length": "Длина сообщения рукопожатия",
	"tls.handshake.version": "Версия в приветствии TLS", "tls.handshake.extensions_server_name": "Имя сайта (SNI)", "tls.handshake.ciphersuite": "Выбранный шифр TLS",
	"tls.handshake.extensions_alpn_str": "Протокол поверх TLS (ALPN: h2, http/1.1)", "tls.handshake.extensions.supported_version": "Версии TLS в приветствии",
	"tls.handshake.extension.type": "Тип расширения TLS", "tls.alert_message.level": "Уровень предупреждения TLS", "tls.alert_message.desc": "Причина предупреждения TLS",

	"dhcp": "DHCP", "dhcp.type": "DHCP: 1 запрос, 2 ответ", "dhcp.id": "ID транзакции DHCP", "dhcp.option.dhcp": "Тип сообщения DHCP (1 Discover, 3 Request, 5 ACK)",
	"dhcp.hw.mac_addr": "MAC клиента DHCP", "dhcp.ip.client": "Адрес клиента DHCP", "dhcp.ip.your": "Выданный адрес DHCP", "dhcp.ip.server": "Адрес сервера DHCP",
	"dhcp.ip.relay": "Адрес ретранслятора DHCP", "dhcp.option.hostname": "Имя устройства в DHCP", "dhcp.option.vendor_class_id": "Производитель в DHCP",
	"dhcp.option.requested_ip_address": "Адрес, который просит клиент", "dhcp.option.dhcp_server_id": "DHCP-сервер", "dhcp.option.subnet_mask": "Маска подсети",
	"dhcp.option.router": "Маршрутизатор из DHCP", "dhcp.option.domain_name_server": "DNS-сервер из DHCP", "dhcp.option.ip_address_lease_time": "Срок аренды адреса, с",

	"ntp": "NTP (точное время)", "ntp.version": "Версия NTP", "ntp.mode": "Режим NTP (3 клиент, 4 сервер)", "ntp.stratum": "Уровень сервера NTP",
	"quic": "QUIC (HTTP/3)", "quic.version": "Версия QUIC", "quic.header_form": "QUIC: 1 длинный заголовок, 0 короткий", "quic.long.packet_type": "Тип пакета QUIC",
	"quic.dcid": "ID соединения получателя QUIC", "quic.scid": "ID соединения отправителя QUIC",
	"data": "Неразобранные данные", "data.len": "Длина неразобранных данных", "data.data": "Неразобранные данные (для contains)",
}

// fieldNeeds: поля, которые надо собрать вместе с указанным.
var fieldNeeds = map[string][]string{}

// FieldHelp — строка для подсказки в строке фильтра.
type FieldHelp struct {
	Name string `json:"name"`
	Desc string `json:"desc"`
}

// Fields возвращает все поля по алфавиту.
func Fields() []FieldHelp {
	out := make([]FieldHelp, 0, len(FieldInfo))
	for k, v := range FieldInfo {
		out = append(out, FieldHelp{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
