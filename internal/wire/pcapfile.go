package wire

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

// Чтение и запись .pcap и .pcapng. Файл приходит от пользователя и может
// быть испорчен нарочно (ср. уязвимости в разборщиках файлов Wireshark),
// поэтому: длины проверяются до выделения памяти, у блоков есть предел
// размера, каждый шаг цикла продвигается по файлу хотя бы на 12 байт.

const (
	maxBlock      = MaxFrameSize + 1024 // самый большой блок pcapng, который читаем
	maxInterfaces = 1024
	maxOptions    = 256
)

var ErrBadFile = errors.New("это не файл .pcap или .pcapng, или он повреждён")

func badFile(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBadFile, fmt.Sprintf(format, a...))
}

// ReadCapture читает файл и отдаёт кадры в add. add может вернуть ошибку,
// чтобы остановить чтение (например, ErrFull).
func ReadCapture(r io.Reader, add func(*Frame) error) error {
	br := bufio.NewReaderSize(r, 1<<16)
	magic, err := br.Peek(4)
	if err != nil {
		return badFile("файл короче 4 байт")
	}
	switch binary.LittleEndian.Uint32(magic) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		return readPcap(br, add)
	case 0x0a0d0d0a:
		return readPcapng(br, add)
	}
	if magic[0] == 0x1f && magic[1] == 0x8b {
		return badFile("файл сжат gzip, распакуйте его")
	}
	return badFile("неизвестная сигнатура")
}

func readPcap(r io.Reader, add func(*Frame) error) error {
	var h [24]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return badFile("заголовок обрезан")
	}
	var bo binary.ByteOrder = binary.LittleEndian
	nano := false
	switch binary.LittleEndian.Uint32(h[:]) {
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		nano = true
	case 0xd4c3b2a1:
		bo = binary.BigEndian
	case 0x4d3cb2a1:
		bo, nano = binary.BigEndian, true
	}
	link := int(bo.Uint32(h[20:]) & 0x0fffffff) // старшие биты — признак FCS
	var rec [16]byte
	for n := 1; ; n++ {
		if _, err := io.ReadFull(r, rec[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return nil // файл оборван на середине: отдаём то, что успели прочитать
			}
			return err
		}
		sec, frac := bo.Uint32(rec[0:]), bo.Uint32(rec[4:])
		incl, orig := bo.Uint32(rec[8:]), bo.Uint32(rec[12:])
		if incl > MaxFrameSize {
			return badFile("пакет %d заявляет длину %d байт", n, incl)
		}
		data := make([]byte, incl)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil
		}
		ns := int64(frac) * 1000
		if nano {
			ns = int64(frac)
		}
		f := &Frame{Time: time.Unix(int64(sec), 0).Add(time.Duration(ns)), Iface: "", Link: link, OrigLen: int(min(orig, math.MaxInt32)), Data: data}
		if err := add(f); err != nil {
			return err
		}
	}
}

type ngIface struct {
	link  int
	name  string
	units uint64 // долей секунды в секунде
	shift uint   // если единицы — степень двойки
}

func readPcapng(r io.Reader, add func(*Frame) error) error {
	var bo binary.ByteOrder = binary.LittleEndian
	var ifaces []ngIface
	var hdr [8]byte
	first := true
	for n := 1; ; n++ {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) && !first {
				return nil
			}
			return badFile("блок %d обрезан", n)
		}
		typ := binary.LittleEndian.Uint32(hdr[:])
		if typ == 0x0a0d0d0a { // Section Header: порядок байтов узнаём из него
			var bom [4]byte
			if _, err := io.ReadFull(r, bom[:]); err != nil {
				return badFile("заголовок секции обрезан")
			}
			switch binary.LittleEndian.Uint32(bom[:]) {
			case 0x1a2b3c4d:
				bo = binary.LittleEndian
			case 0x4d3c2b1a:
				bo = binary.BigEndian
			default:
				return badFile("неверный порядок байтов в заголовке секции")
			}
			l := bo.Uint32(hdr[4:])
			if l < 28 || l%4 != 0 || l > maxBlock {
				return badFile("неверная длина заголовка секции: %d", l)
			}
			if _, err := io.CopyN(io.Discard, r, int64(l-12)); err != nil {
				return badFile("заголовок секции обрезан")
			}
			ifaces = ifaces[:0] // у новой секции свои интерфейсы
			first = false
			continue
		}
		if first {
			return badFile("файл не начинается с заголовка секции")
		}
		l := bo.Uint32(hdr[4:])
		if l < 12 || l%4 != 0 || l > maxBlock {
			return badFile("блок %d: неверная длина %d", n, l)
		}
		body := make([]byte, l-8) // тело и завершающая длина
		if _, err := io.ReadFull(r, body); err != nil {
			return nil
		}
		if bo.Uint32(body[len(body)-4:]) != l {
			return badFile("блок %d: длины в начале и в конце не совпадают", n)
		}
		body = body[:len(body)-4]
		switch bo.Uint32(hdr[:]) {
		case 1: // Interface Description
			if len(body) < 8 {
				return badFile("описание интерфейса обрезано")
			}
			if len(ifaces) >= maxInterfaces {
				return badFile("слишком много интерфейсов")
			}
			ifc := ngIface{link: int(bo.Uint16(body)), units: 1_000_000}
			parseNgOptions(bo, body[8:], func(code uint16, v []byte) {
				switch code {
				case 2: // if_name
					ifc.name = printable(v, 64)
				case 9: // if_tsresol
					if len(v) >= 1 {
						if v[0]&0x80 == 0 {
							e := min(int(v[0]), 18)
							ifc.units = uint64(math.Pow10(e))
						} else {
							ifc.shift = uint(min(v[0]&0x7f, 63))
							ifc.units = 0
						}
					}
				}
			})
			ifaces = append(ifaces, ifc)
		case 6: // Enhanced Packet
			if len(body) < 20 {
				return badFile("блок пакета обрезан")
			}
			id := int(bo.Uint32(body))
			ts := uint64(bo.Uint32(body[4:]))<<32 | uint64(bo.Uint32(body[8:]))
			capl, orig := bo.Uint32(body[12:]), bo.Uint32(body[16:])
			if id >= len(ifaces) {
				return badFile("пакет ссылается на несуществующий интерфейс %d", id)
			}
			if uint64(capl) > uint64(len(body)-20) {
				return badFile("пакет длиннее своего блока")
			}
			ifc := ifaces[id]
			f := &Frame{Time: ngTime(ifc, ts), Iface: ifc.name, Link: ifc.link, OrigLen: int(min(orig, math.MaxInt32)),
				Data: append([]byte(nil), body[20:20+capl]...)}
			if err := add(f); err != nil {
				return err
			}
		case 3: // Simple Packet: без времени, интерфейс 0
			if len(body) < 4 || len(ifaces) == 0 {
				return badFile("простой блок пакета без интерфейса")
			}
			orig := bo.Uint32(body)
			data := body[4:]
			if uint64(len(data)) > uint64(orig) {
				data = data[:orig]
			}
			f := &Frame{Time: time.Unix(0, 0), Iface: ifaces[0].name, Link: ifaces[0].link, OrigLen: int(min(orig, math.MaxInt32)), Data: append([]byte(nil), data...)}
			if err := add(f); err != nil {
				return err
			}
		}
		// остальные блоки (статистика, имена, журналы) пропускаем
	}
}

// parseNgOptions обходит опции: код(2), длина(2), значение с выравниванием до 4.
func parseNgOptions(bo binary.ByteOrder, b []byte, f func(code uint16, v []byte)) {
	for i := 0; len(b) >= 4 && i < maxOptions; i++ {
		code, l := bo.Uint16(b), int(bo.Uint16(b[2:]))
		if code == 0 || 4+l > len(b) {
			return
		}
		f(code, b[4:4+l])
		adv := 4 + (l+3)&^3
		if adv > len(b) {
			return
		}
		b = b[adv:]
	}
}

func ngTime(ifc ngIface, ts uint64) time.Time {
	if ifc.units == 0 {
		sec := ts >> ifc.shift
		frac := ts & (1<<ifc.shift - 1)
		ns := float64(frac) / float64(uint64(1)<<ifc.shift) * 1e9
		return time.Unix(int64(min(sec, math.MaxInt64/2)), int64(ns))
	}
	sec, frac := ts/ifc.units, ts%ifc.units
	ns := float64(frac) / float64(ifc.units) * 1e9
	return time.Unix(int64(min(sec, math.MaxInt64/2)), int64(ns))
}

// ngWriter пишет pcapng по одному кадру: у каждой пары «интерфейс, тип кадра»
// своё описание, поэтому Wi-Fi и VPN уживаются в одном файле.
type ngWriter struct {
	bw  *bufio.Writer
	n   int64 // сколько байт записано
	ids map[ngKey]uint32
}

type ngKey struct {
	name string
	link int
}

func newNgWriter(w io.Writer) *ngWriter {
	g := &ngWriter{bw: bufio.NewWriterSize(w, 1<<16), ids: map[ngKey]uint32{}}
	// Section Header: BOM, версия 1.0, длина секции неизвестна (-1)
	shb := make([]byte, 16)
	le := binary.LittleEndian
	le.PutUint32(shb, 0x1a2b3c4d)
	le.PutUint16(shb[4:], 1)
	le.PutUint64(shb[8:], math.MaxUint64)
	g.block(0x0a0d0d0a, shb)
	return g
}

// block пишет блок. Ошибку bufio запоминает и вернёт при следующей записи или Flush.
func (g *ngWriter) block(typ uint32, body []byte) {
	le := binary.LittleEndian
	pad := (4 - len(body)%4) % 4
	l := uint32(12 + len(body) + pad)
	var h [8]byte
	le.PutUint32(h[:], typ)
	le.PutUint32(h[4:], l)
	g.bw.Write(h[:])
	g.bw.Write(body)
	g.bw.Write(make([]byte, pad))
	le.PutUint32(h[:4], l)
	g.bw.Write(h[:4])
	g.n += int64(l)
}

func (g *ngWriter) Flush() error { return g.bw.Flush() }

func (g *ngWriter) Write(f *Frame) error {
	le := binary.LittleEndian
	k := ngKey{f.Iface, f.Link}
	id, ok := g.ids[k]
	if !ok {
		id = uint32(len(g.ids))
		g.ids[k] = id
		idb := make([]byte, 8)
		le.PutUint16(idb, uint16(f.Link))
		le.PutUint32(idb[4:], MaxFrameSize)
		if name := strings.TrimSpace(k.name); name != "" {
			opt := make([]byte, 4, 4+len(name)+3)
			le.PutUint16(opt, 2)
			le.PutUint16(opt[2:], uint16(len(name)))
			opt = append(opt, name...)
			opt = append(opt, make([]byte, (4-len(name)%4)%4)...)
			idb = append(idb, opt...)
			idb = append(idb, 0, 0, 0, 0) // opt_endofopt
		}
		g.block(1, idb)
	}
	us := uint64(f.Time.UnixMicro())
	epb := make([]byte, 20, 20+len(f.Data))
	le.PutUint32(epb, id)
	le.PutUint32(epb[4:], uint32(us>>32))
	le.PutUint32(epb[8:], uint32(us))
	le.PutUint32(epb[12:], uint32(len(f.Data)))
	le.PutUint32(epb[16:], uint32(max(f.OrigLen, len(f.Data))))
	g.block(6, append(epb, f.Data...))
	_, err := g.bw.Write(nil) // узнать, не было ли ошибки
	return err
}

// WritePcapng пишет кадры в формате pcapng.
func WritePcapng(w io.Writer, frames []*Frame) error {
	g := newNgWriter(w)
	for _, f := range frames {
		if err := g.Write(f); err != nil {
			return err
		}
	}
	return g.Flush()
}

// ErrMixedLinks: в классическом .pcap тип кадра один на весь файл.
var ErrMixedLinks = errors.New("пакеты с разных видов карт в один .pcap не помещаются: сохраните .pcapng или оставьте фильтром одну карту")

// WritePcap пишет кадры в классическом формате .pcap (микросекунды): его
// понимают и старые программы.
func WritePcap(w io.Writer, frames []*Frame) error {
	if len(frames) == 0 {
		return errors.New("нет пакетов для сохранения")
	}
	for _, f := range frames {
		if f.Link != frames[0].Link {
			return ErrMixedLinks
		}
	}
	bw := bufio.NewWriter(w)
	le := binary.LittleEndian
	h := make([]byte, 24)
	le.PutUint32(h, 0xa1b2c3d4)
	le.PutUint16(h[4:], 2) // версия 2.4
	le.PutUint16(h[6:], 4)
	le.PutUint32(h[16:], MaxFrameSize)
	le.PutUint32(h[20:], uint32(frames[0].Link))
	bw.Write(h)
	for _, f := range frames {
		us := max(f.Time.UnixMicro(), 0)
		rec := make([]byte, 16)
		le.PutUint32(rec, uint32(min(us/1e6, math.MaxUint32)))
		le.PutUint32(rec[4:], uint32(us%1e6))
		le.PutUint32(rec[8:], uint32(len(f.Data)))
		le.PutUint32(rec[12:], uint32(max(f.OrigLen, len(f.Data))))
		bw.Write(rec)
		bw.Write(f.Data)
	}
	return bw.Flush()
}
