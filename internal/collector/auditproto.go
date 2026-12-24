package collector

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

// SSH и SMB для аудита: только первое сообщение, где стороны договариваются о
// версиях и алгоритмах. До входа и пароля дело не доходит. Ответы присылает
// кто угодно, поэтому каждое чтение проверяет границы.

func (a *auditor) dial(port int) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: auditTimeout}).DialContext(a.ctx, "tcp", a.addr(port))
	if err == nil {
		conn.SetDeadline(time.Now().Add(auditTimeout))
	}
	return conn, err
}

// ---------- SSH ----------

// sshOffer это алгоритмы, которые предлагает сервер.
type sshOffer struct{ kex, hostKeys, ciphers, macs []string }

func (a *auditor) ssh(port int) {
	conn, err := a.dial(port)
	if err != nil {
		return
	}
	defer conn.Close()
	banner, offer, err := sshHello(conn)
	if banner == "" {
		return
	}
	v1 := strings.HasPrefix(banner, "SSH-1.")
	if err != nil && !v1 {
		return
	}
	a.checked("ssh", port)
	if v1 { // 1.99 значит «умею и первую, и вторую»
		a.res.add("ssh-v1", port, banner)
	}
	if slices.Contains(offer.ciphers, "none") {
		a.res.add("ssh-none", port, "")
	}
	if w := offer.weak(); len(w) > 0 {
		a.res.add("ssh-weak", port, strings.Join(w, ", "))
	}
}

func sshHello(rw io.ReadWriter) (banner string, o sshOffer, err error) {
	r := bufio.NewReaderSize(io.LimitReader(rw, 64<<10), 4096)
	for range 20 { // до представления сервер может прислать несколько строк
		line, err := r.ReadSlice('\n')
		if err != nil {
			return "", o, err
		}
		if bytes.HasPrefix(line, []byte("SSH-")) {
			banner = strings.TrimSpace(string(line))
			break
		}
	}
	if banner == "" {
		return "", o, errors.New("не SSH")
	}
	if strings.HasPrefix(banner, "SSH-1.") && !strings.HasPrefix(banner, "SSH-1.99") {
		return banner, o, nil
	}
	if _, err := io.WriteString(rw, "SSH-2.0-PacketPulse\r\n"); err != nil {
		return banner, o, err
	}
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return banner, o, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n < 2 || n > 35000 {
		return banner, o, errors.New("неверная длина")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return banner, o, err
	}
	o, err = parseKexInit(b)
	return banner, o, err
}

// parseKexInit: длина дополнения, тип 20, 16 случайных байт, затем списки имён.
func parseKexInit(b []byte) (o sshOffer, err error) {
	if len(b) < 18 || b[1] != 20 {
		return o, errors.New("не KEXINIT")
	}
	b = b[18:]
	lists := [6][]string{}
	for i := range lists {
		if len(b) < 4 {
			return o, errors.New("обрезан")
		}
		n := binary.BigEndian.Uint32(b)
		if uint64(n) > uint64(len(b)-4) {
			return o, errors.New("обрезан")
		}
		if n > 0 {
			lists[i] = strings.Split(string(b[4:4+n]), ",")
		}
		b = b[4+n:]
	}
	// Шифры и подписи идут парами, для каждого направления.
	return sshOffer{lists[0], lists[1], append(lists[2], lists[3]...), append(lists[4], lists[5]...)}, nil
}

func (o sshOffer) weak() []string {
	var res []string
	add := func(list []string, bad func(string) bool) {
		for _, s := range list {
			if bad(s) && !slices.Contains(res, s) {
				res = append(res, s)
			}
		}
	}
	add(o.kex, func(s string) bool {
		return s == "diffie-hellman-group1-sha1" || s == "diffie-hellman-group-exchange-sha1"
	})
	// ssh-rsa с SHA-1 плох, только если ничего лучше сервер не предлагает.
	onlyRSA := !slices.ContainsFunc(o.hostKeys, func(s string) bool { return s != "ssh-rsa" && s != "ssh-dss" })
	add(o.hostKeys, func(s string) bool { return s == "ssh-dss" || s == "ssh-rsa" && onlyRSA })
	add(o.ciphers, func(s string) bool {
		return strings.HasPrefix(s, "arcfour") || slices.Contains([]string{"3des-cbc", "des-cbc", "blowfish-cbc", "cast128-cbc"}, s)
	})
	add(o.macs, func(s string) bool {
		return s == "none" || strings.HasPrefix(s, "hmac-md5") || strings.HasPrefix(s, "hmac-sha1-96")
	})
	return res
}

// ---------- SMB ----------

func (a *auditor) smb(port int) {
	v2 := a.smbAsk(port, smb2Negotiate())
	v1 := a.smbAsk(port, smb1Negotiate())
	sign, ok := smb2Signing(v2)
	old := smb1Accepted(v1)
	if !ok && !old {
		return
	}
	a.checked("smb", port)
	if old {
		a.res.add("smb-v1", port, "")
	}
	if ok && !sign {
		a.res.add("smb-sign", port, "")
	}
}

// smbAsk отправляет одно сообщение и читает один ответ, без длины в начале.
func (a *auditor) smbAsk(port int, msg []byte) []byte {
	conn, err := a.dial(port)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if _, err := conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...)); err != nil {
		return nil
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != 0 {
		return nil
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > 64<<10 {
		return nil
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(conn, b); err != nil {
		return nil
	}
	return b
}

func smb2Negotiate() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	b := make([]byte, 64+36)
	copy(b, "\xfeSMB")
	le := binary.LittleEndian
	le.PutUint16(b[4:], 64)
	le.PutUint16(b[14:], 1) // просим один кредит
	le.PutUint16(b[64:], 36)
	le.PutUint16(b[66:], uint16(len(dialects)))
	le.PutUint16(b[68:], 1) // подпись умеем
	copy(b[76:92], "PacketPulseAudit")
	for _, d := range dialects {
		b = le.AppendUint16(b, d)
	}
	return b
}

// smb2Signing: требует ли сервер подпись. ok=false: ответ непонятен.
func smb2Signing(b []byte) (required, ok bool) {
	if len(b) < 70 || string(b[:4]) != "\xfeSMB" || binary.LittleEndian.Uint32(b[8:]) != 0 || binary.LittleEndian.Uint16(b[12:]) != 0 || binary.LittleEndian.Uint16(b[64:]) != 65 {
		return false, false
	}
	return b[66]&2 != 0, true
}

func smb1Negotiate() []byte {
	b := make([]byte, 32)
	copy(b, "\xffSMB\x72")
	b[9] = 0x18
	binary.LittleEndian.PutUint16(b[10:], 0xc853)
	dialect := "\x02NT LM 0.12\x00"
	b = append(b, 0, byte(len(dialect)), 0)
	return append(b, dialect...)
}

// smb1Accepted: сервер выбрал единственную предложенную версию, SMBv1.
func smb1Accepted(b []byte) bool {
	return len(b) >= 35 && string(b[:5]) == "\xffSMB\x72" && binary.LittleEndian.Uint32(b[5:]) == 0 && b[32] > 0 && binary.LittleEndian.Uint16(b[33:]) == 0
}
