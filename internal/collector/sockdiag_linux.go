package collector

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"

	"golang.org/x/sys/unix"
)

// Соединения читаем у ядра через netlink (sock_diag), как команда ss: рядом с
// адресами ядро отдаёт счётчики TCP. В /proc/net/tcp байтов нет. Прав
// администратора это не требует. Для UDP счётчиков у ядра нет.

const (
	diagReqLen = 56 // struct inet_diag_req_v2
	diagMsgLen = 72 // struct inet_diag_msg
	diagInfo   = 2  // INET_DIAG_INFO: struct tcp_info

	// Смещения в struct tcp_info: поля в ней только добавляют в конец.
	tcpiRTT      = 68
	tcpiAcked    = 120 // с ядра 4.1
	tcpiReceived = 128
	tcpiSegsOut  = 136 // с ядра 4.2
	tcpiSegsIn   = 140
)

// Состояния TCP в ядре по порядку номеров, имена как в nettop: их знает страница.
var tcpStates = []string{"", "Established", "SynSent", "SynReceived", "FinWait1", "FinWait2", "TimeWait",
	"Closed", "CloseWait", "LastAck", "Listen", "Closing"}

const (
	stEstablished = 1
	stSynRecv     = 3
	stTimeWait    = 6
	stClose       = 7
	stListen      = 10

	udpMask = 1 << stEstablished // только сокеты с известным адресатом
	tcpMask = 1<<12 - 2 - 1<<stSynRecv - 1<<stTimeWait - 1<<stClose - 1<<stListen
)

type diagSock struct {
	proto         string // tcp4, tcp6, udp4, udp6
	state         string
	local, remote netip.AddrPort
	ifindex       int
	cookie        uint64 // номер сокета, не повторяется до перезагрузки
	inode         uint32 // 0: программа сокет уже закрыла
	in, out       uint64
	pktIn, pktOut uint64
	rttMs         float64
}

// readSockets возвращает все соединения TCP и UDP этого компьютера.
func readSockets() ([]diagSock, error) {
	var res []diagSock
	for _, q := range []struct {
		family, proto uint8
		states        uint32
	}{{unix.AF_INET, unix.IPPROTO_TCP, tcpMask}, {unix.AF_INET6, unix.IPPROTO_TCP, tcpMask},
		{unix.AF_INET, unix.IPPROTO_UDP, udpMask}, {unix.AF_INET6, unix.IPPROTO_UDP, udpMask}} {
		socks, err := diagDump(q.family, q.proto, q.states)
		if q.family == unix.AF_INET6 && errors.Is(err, unix.ENOENT) {
			continue // IPv6 в ядре выключен
		}
		if err != nil {
			return nil, fmt.Errorf("sock_diag: %w", err)
		}
		res = append(res, socks...)
	}
	return res, nil
}

func diagDump(family, proto uint8, states uint32) ([]diagSock, error) {
	req := make([]byte, diagReqLen)
	req[0], req[1], req[2] = family, proto, 1<<(diagInfo-1)
	binary.NativeEndian.PutUint32(req[4:], states)
	var res []diagSock
	err := netlinkAsk(unix.NETLINK_SOCK_DIAG, unix.SOCK_DIAG_BY_FAMILY, unix.NLM_F_DUMP, req, func(typ uint16, b []byte) bool {
		if s, ok := parseDiag(b, proto); ok && typ == unix.SOCK_DIAG_BY_FAMILY {
			res = append(res, s)
		}
		return true
	})
	return res, err
}

// parseDiag разбирает inet_diag_msg и вложенную в него tcp_info.
func parseDiag(b []byte, proto uint8) (s diagSock, ok bool) {
	if len(b) < diagMsgLen {
		return s, false
	}
	ne := binary.NativeEndian
	addr := func(b []byte) netip.Addr {
		if s.proto == "4" {
			return netip.AddrFrom4([4]byte(b[:4]))
		}
		return netip.AddrFrom16([16]byte(b[:16])).Unmap() // IPv4 через сокет IPv6
	}
	switch b[0] {
	case unix.AF_INET:
		s.proto = "4"
	case unix.AF_INET6:
		s.proto = "6"
	default:
		return s, false
	}
	s.local = netip.AddrPortFrom(addr(b[8:]), binary.BigEndian.Uint16(b[4:]))
	s.remote = netip.AddrPortFrom(addr(b[24:]), binary.BigEndian.Uint16(b[6:]))
	if s.remote.Addr().Is4() {
		s.proto = "4"
	}
	s.ifindex = int(ne.Uint32(b[40:]))
	s.cookie = uint64(ne.Uint32(b[44:])) | uint64(ne.Uint32(b[48:]))<<32
	s.inode = ne.Uint32(b[68:])
	if proto == unix.IPPROTO_UDP {
		s.proto = "udp" + s.proto
		return s, true
	}
	s.proto = "tcp" + s.proto
	if int(b[1]) < len(tcpStates) {
		s.state = tcpStates[b[1]]
	}
	for typ, v := range netlinkAttrs(b[diagMsgLen:]) {
		if typ == diagInfo {
			s.counters(v)
		}
	}
	return s, true
}

func (s *diagSock) counters(b []byte) {
	ne := binary.NativeEndian
	if len(b) >= tcpiRTT+4 {
		s.rttMs = float64(ne.Uint32(b[tcpiRTT:])) / 1000
	}
	if len(b) >= tcpiReceived+8 {
		s.out, s.in = ne.Uint64(b[tcpiAcked:]), ne.Uint64(b[tcpiReceived:])
	}
	if len(b) >= tcpiSegsIn+4 {
		s.pktOut, s.pktIn = uint64(ne.Uint32(b[tcpiSegsOut:])), uint64(ne.Uint32(b[tcpiSegsIn:]))
	}
}

func portNum(p uint16) string { return strconv.Itoa(int(p)) }
