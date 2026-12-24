package carve

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"io"
	"strings"
)

// Подписи форматов. Подпись из нескольких байт часто встречается случайно,
// поэтому каждая находка ещё проверяется: check читает заголовок и, если
// может, узнаёт размер. Каждое чтение проверяет границы, у циклов есть предел.

type signature struct {
	id, name, ext string
	magic         string
	at            int  // подпись стоит не в начале, а на столько байт дальше
	exec          bool // программа
	deep          bool // внутри стоит искать дальше (прошивки)
	// check: size 0 значит «размер неизвестен», note дополняет описание.
	check func(b []byte) (size int, note string, ok bool)
}

var (
	le = binary.LittleEndian
	be = binary.BigEndian
)

var signatures = []signature{
	{id: "png", name: "Картинка PNG", ext: ".png", magic: "\x89PNG\r\n\x1a\n", check: checkPNG},
	{id: "jpeg", name: "Картинка JPEG", ext: ".jpg", magic: "\xff\xd8\xff", check: checkJPEG},
	{id: "gif", name: "Картинка GIF", ext: ".gif", magic: "GIF8", check: checkGIF},
	{id: "riff", name: "Файл RIFF (WebP, WAV, AVI)", ext: ".riff", magic: "RIFF", check: checkRIFF},
	{id: "pdf", name: "Документ PDF", ext: ".pdf", magic: "%PDF-", check: checkPDF},
	{id: "zip", name: "Архив ZIP", ext: ".zip", magic: "PK\x03\x04", check: checkZIP},
	{id: "gzip", name: "Архив gzip", ext: ".gz", magic: "\x1f\x8b\x08", check: checkGzip},
	{id: "bzip2", name: "Архив bzip2", ext: ".bz2", magic: "BZh", check: checkBzip2},
	{id: "xz", name: "Архив xz", ext: ".xz", magic: "\xfd7zXZ\x00", check: checkXZ},
	{id: "zstd", name: "Архив Zstandard", ext: ".zst", magic: "\x28\xb5\x2f\xfd", check: checkZstd},
	{id: "7z", name: "Архив 7-Zip", ext: ".7z", magic: "7z\xbc\xaf\x27\x1c", check: check7z},
	{id: "rar", name: "Архив RAR", ext: ".rar", magic: "Rar!\x1a\x07", check: checkRAR},
	{id: "tar", name: "Архив tar", ext: ".tar", magic: "ustar", at: 257, check: checkTar},
	{id: "ole", name: "Документ Office старого формата", ext: ".doc", magic: "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", check: when(512, func(b []byte) bool { return b[28] == 0xfe && b[29] == 0xff })},
	{id: "sqlite", name: "База данных SQLite", ext: ".sqlite", magic: "SQLite format 3\x00", check: checkSQLite},
	{id: "mp4", name: "Видео или звук MP4", ext: ".mp4", magic: "ftyp", at: 4, check: checkMP4},
	{id: "ogg", name: "Звук Ogg", ext: ".ogg", magic: "OggS\x00\x02", check: when(28, func(b []byte) bool { return le.Uint64(b[6:]) == 0 && b[26] > 0 })},
	{id: "flac", name: "Звук FLAC", ext: ".flac", magic: "fLaC\x00\x00\x00\x22", check: when(42, func(b []byte) bool {
		return be.Uint16(b[8:]) >= 16 && be.Uint16(b[10:]) >= be.Uint16(b[8:]) && be.Uint32(b[18:])>>12 <= 384_000 && b[18]|b[19] != 0
	})},
	{id: "mp3", name: "Звук MP3", ext: ".mp3", magic: "ID3", check: checkID3},
	{id: "elf", name: "Программа Linux (ELF)", ext: ".elf", magic: "\x7fELF", exec: true, check: checkELF},
	{id: "pe", name: "Программа Windows (EXE, DLL)", ext: ".exe", magic: "MZ", exec: true, check: checkPE},
	{id: "macho", name: "Программа macOS (Mach-O)", ext: ".macho", magic: "\xcf\xfa\xed\xfe", exec: true, check: checkMachO},
	{id: "fat", name: "Программа macOS (Mach-O)", ext: ".macho", magic: "\xca\xfe\xba\xbe\x00\x00\x00", exec: true, check: checkFat},
	{id: "wasm", name: "Программа WebAssembly", ext: ".wasm", magic: "\x00asm\x01\x00\x00\x00", exec: true, check: when(8, func(b []byte) bool { return len(b) == 8 || b[8] <= 13 })},
	{id: "deb", name: "Пакет Debian", ext: ".deb", magic: "!<arch>\ndebian", exec: true, check: when(68, func(b []byte) bool { return b[66] == '`' && b[67] == '\n' })},
	{id: "uimage", name: "Образ U-Boot (uImage)", ext: ".uimage", magic: "\x27\x05\x19\x56", deep: true, check: checkUImage},
	{id: "trx", name: "Прошивка роутера TRX", ext: ".trx", magic: "HDR0", deep: true, check: checkTRX},
	{id: "dtb", name: "Описание устройства (Device Tree)", ext: ".dtb", magic: "\xd0\x0d\xfe\xed", deep: true, check: checkDTB},
	{id: "android", name: "Загрузочный образ Android", ext: ".img", magic: "ANDROID!", deep: true, check: when(608, func(b []byte) bool { n := le.Uint32(b[36:]); return n >= 2048 && n <= 65536 && n&(n-1) == 0 })},
	{id: "squashfs", name: "Файловая система SquashFS", ext: ".squashfs", magic: "hsqs", check: checkSquashFS},
	{id: "ubi", name: "Образ флеш-памяти UBI", ext: ".ubi", magic: "UBI#\x01", deep: true, check: when(64, func(b []byte) bool {
		return b[5]|b[6]|b[7] == 0 && be.Uint32(b[16:]) >= 64 && be.Uint32(b[16:]) <= 65536
	})},
	{id: "key", name: "Закрытый ключ", ext: ".pem", magic: "-----BEGIN ", check: checkPEM(true)},
	{id: "cert", name: "Сертификат или открытый ключ", ext: ".pem", magic: "-----BEGIN ", check: checkPEM(false)},
}

// when: размер неизвестен, но заголовок проверяется. least: меньше не бывает.
func when(least int, ok func([]byte) bool) func([]byte) (int, string, bool) {
	return func(b []byte) (int, string, bool) { return 0, "", len(b) >= least && ok(b) }
}

func checkXZ(b []byte) (int, string, bool) {
	return 0, "", len(b) >= 12 && crc32.ChecksumIEEE(b[6:8]) == le.Uint32(b[8:])
}

func checkRAR(b []byte) (int, string, bool) {
	return 0, "", len(b) >= 20 && (b[6] == 0 && b[9] == 0x73 || b[6] == 1 && b[7] == 0)
}

func dims(w, h int) string { return itoa(w) + "×" + itoa(h) }

func checkPNG(b []byte) (int, string, bool) {
	if len(b) < 33 || string(b[12:16]) != "IHDR" {
		return 0, "", false
	}
	note := dims(int(be.Uint32(b[16:])), int(be.Uint32(b[20:])))
	for p := 8; p+12 <= len(b); {
		n := int(be.Uint32(b[p:]))
		if n > len(b)-p-12 {
			break
		}
		typ := string(b[p+4 : p+8])
		if p += 12 + n; typ == "IEND" {
			return p, note, true
		}
	}
	return 0, note, true
}

func checkJPEG(b []byte) (int, string, bool) {
	note, scan := "", false
	for p := 2; p+4 <= len(b); {
		if b[p] != 0xff {
			return 0, note, scan
		}
		m := b[p+1]
		if m == 0xff { // заполнение
			p++
			continue
		}
		if m == 0xd9 {
			return p + 2, note, true
		}
		if m < 0xc0 || m == 0xd8 || m >= 0xd0 && m <= 0xd7 {
			return 0, note, scan
		}
		n := int(be.Uint16(b[p+2:]))
		if n < 2 || p+2+n > len(b) {
			return 0, note, scan
		}
		if m >= 0xc0 && m <= 0xcf && m != 0xc4 && m != 0xc8 && m != 0xcc && n >= 7 {
			note = dims(int(be.Uint16(b[p+7:])), int(be.Uint16(b[p+5:])))
		}
		p += 2 + n
		if m != 0xda {
			continue
		}
		scan = true
		for ; p+1 < len(b); p++ { // сжатые данные: до следующего настоящего маркера
			if b[p] == 0xff && b[p+1] != 0 && (b[p+1] < 0xd0 || b[p+1] > 0xd7) {
				break
			}
		}
	}
	// Конец мог попасть ровно на последние два байта.
	if n := len(b); scan && n > 2 && b[n-2] == 0xff && b[n-1] == 0xd9 {
		return n, note, true
	}
	return 0, note, scan
}

func checkGIF(b []byte) (int, string, bool) {
	if len(b) < 13 || b[4] != '7' && b[4] != '9' || b[5] != 'a' {
		return 0, "", false
	}
	if le.Uint16(b[6:]) == 0 || le.Uint16(b[8:]) == 0 {
		return 0, "", false
	}
	note := dims(int(le.Uint16(b[6:])), int(le.Uint16(b[8:])))
	table := func(flags byte) int {
		if flags&0x80 == 0 {
			return 0
		}
		return 3 << (flags&7 + 1)
	}
	p := 13 + table(b[10])
	for p < len(b) {
		switch b[p] {
		case 0x3b:
			return p + 1, note, true
		case 0x21:
			p += 2
		case 0x2c:
			if p+10 > len(b) {
				return 0, note, true
			}
			p += 11 + table(b[p+9])
		default:
			return 0, note, true
		}
		for p < len(b) && b[p] != 0 {
			p += 1 + int(b[p])
		}
		p++
	}
	return 0, note, true
}

func checkRIFF(b []byte) (int, string, bool) {
	if len(b) < 12 {
		return 0, "", false
	}
	typ := map[string]string{"WEBP": "WebP", "WAVE": "WAV", "AVI ": "AVI"}[string(b[8:12])]
	n := int(le.Uint32(b[4:]))
	return whole(b, 8+n), typ, typ != "" && n >= 12
}

func checkPDF(b []byte) (int, string, bool) {
	if len(b) < 8 || b[5] < '0' || b[5] > '9' {
		return 0, "", false
	}
	note := "версия " + string(b[5]) + "." + string(rune(min(max(b[7], '0'), '9')))
	end := len(b)
	if i := bytes.Index(b[5:], []byte("%PDF-")); i >= 0 {
		end = 5 + i
	}
	i := bytes.LastIndex(b[:end], []byte("%%EOF"))
	if i < 0 {
		return 0, note, true
	}
	for i += 5; i < end && (b[i] == '\r' || b[i] == '\n'); {
		i++
	}
	return i, note, true
}

func checkZIP(b []byte) (int, string, bool) {
	if len(b) < 30 || le.Uint16(b[4:]) > 63 || le.Uint16(b[26:]) == 0 {
		return 0, "", false
	}
	// Конец архива: запись, у которой оглавление стоит ровно перед ней.
	for p := 0; ; {
		i := bytes.Index(b[p:], []byte("PK\x05\x06"))
		if i < 0 || p+i+22 > len(b) {
			return 0, "", true
		}
		p += i
		size, off := int(le.Uint32(b[p+12:])), int(le.Uint32(b[p+16:]))
		if size+off == p {
			return min(p+22+int(le.Uint16(b[p+20:])), len(b)), "", true
		}
		p += 4
	}
}

// Пробная распаковка: сколько байт данных читаем, чтобы узнать конец архива.
const maxProbe = 64 << 20

type countReader struct {
	r *bytes.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) { n, err := c.r.Read(p); c.n += n; return n, err }
func (c *countReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

func checkGzip(b []byte) (int, string, bool) {
	if len(b) < 18 || b[3]&0xe0 != 0 {
		return 0, "", false
	}
	p, note := 10, ""
	if b[3]&4 != 0 {
		p += 2 + int(le.Uint16(b[10:]))
	}
	for _, f := range []byte{8, 16} {
		if b[3]&f == 0 {
			continue
		}
		if p >= len(b) {
			return 0, "", false
		}
		i := bytes.IndexByte(b[p:min(len(b), p+1024)], 0)
		if i < 0 {
			return 0, "", false
		}
		if f == 8 {
			note = clean(string(b[p:p+i]), 100)
		}
		p += i + 1
	}
	if b[3]&2 != 0 {
		p += 2
	}
	if p >= len(b) {
		return 0, "", false
	}
	c := &countReader{r: bytes.NewReader(b[p:])}
	n, err := io.Copy(io.Discard, io.LimitReader(flate.NewReader(c), maxProbe))
	switch {
	case err != nil && err != io.ErrUnexpectedEOF:
		return 0, "", false // случайное совпадение
	case err != nil || n == maxProbe || p+c.n+8 > len(b):
		return 0, note, n > 0
	}
	return p + c.n + 8, note, true
}

func checkBzip2(b []byte) (int, string, bool) {
	if len(b) < 14 || b[3] < '1' || b[3] > '9' || string(b[4:10]) != "1AY&SY" {
		return 0, "", false
	}
	_, err := bzip2.NewReader(bufio.NewReader(bytes.NewReader(b))).Read(make([]byte, 1))
	return 0, "", err == nil || err == io.EOF
}

func checkZstd(b []byte) (int, string, bool) {
	if len(b) < 24 || b[4]&0x08 != 0 {
		return 0, "", false
	}
	single := int(b[4] >> 5 & 1)
	p := 5 + 1 - single + []int{0, 1, 2, 4}[b[4]&3] + []int{single, 2, 4, 8}[b[4]>>6]
	block := int(b[p]) | int(b[p+1])<<8 | int(b[p+2])<<16
	return 0, "", block>>1&3 != 3 && block>>3 <= 128<<10
}

func check7z(b []byte) (int, string, bool) {
	if len(b) < 32 || crc32.ChecksumIEEE(b[12:32]) != le.Uint32(b[8:]) {
		return 0, "", false
	}
	off, n := le.Uint64(b[12:]), le.Uint64(b[20:])
	if off > uint64(len(b)) || n > uint64(len(b)) {
		return 0, "", true
	}
	return whole(b, 32+int(off+n)), "", true
}

func checkTar(b []byte) (int, string, bool) {
	p, files := 0, 0
	for ; p+512 <= len(b) && files < 100_000; files++ {
		h := b[p : p+512]
		sum, want := 0, octal(h[148:156])
		for i, c := range h {
			if i >= 148 && i < 156 {
				c = ' '
			}
			sum += int(c)
		}
		if sum != want {
			break
		}
		n := octal(h[124:136])
		if n < 0 || n > len(b) {
			break
		}
		p += 512 + (n+511)/512*512
	}
	if files == 0 {
		return 0, "", false
	}
	if p > len(b) {
		return 0, "", true
	}
	for i := 0; i < 2 && p+512 <= len(b) && len(bytes.Trim(b[p:p+512], "\x00")) == 0; i++ {
		p += 512
	}
	return p, "", true
}

func octal(b []byte) int {
	n := 0
	for _, c := range bytes.Trim(b, " \x00") {
		if c < '0' || c > '7' || n > 1<<40 {
			return -1
		}
		n = n*8 + int(c-'0')
	}
	return n
}

func checkSQLite(b []byte) (int, string, bool) {
	if len(b) < 100 {
		return 0, "", false
	}
	page := int(be.Uint16(b[16:]))
	if page == 1 {
		page = 65536
	}
	if page < 512 || page&(page-1) != 0 {
		return 0, "", false
	}
	return whole(b, page*int(be.Uint32(b[28:]))), "", true
}

func checkMP4(b []byte) (int, string, bool) {
	if len(b) < 16 {
		return 0, "", false
	}
	if n := be.Uint32(b); n < 16 || n > 512 {
		return 0, "", false
	}
	for _, c := range b[8:12] {
		if c < 0x20 || c > 0x7e {
			return 0, "", false
		}
	}
	p := 0
	for p+8 <= len(b) {
		n := int(be.Uint32(b[p:]))
		if n == 1 && p+16 <= len(b) {
			if big := be.Uint64(b[p+8:]); big <= uint64(len(b)) {
				n = int(big)
			}
		}
		for _, c := range b[p+4 : p+8] {
			if c < 0x20 || c > 0x7e {
				return p, "", true
			}
		}
		if n < 8 || n > len(b)-p {
			return 0, "", true
		}
		p += n
	}
	return p, "", true
}

func checkID3(b []byte) (int, string, bool) {
	ok := len(b) > 10 && b[3] >= 2 && b[3] <= 4 && b[4] == 0 && (b[6]|b[7]|b[8]|b[9])&0x80 == 0
	return 0, "", ok
}

var elfMachines = map[uint16]string{3: "x86", 8: "MIPS", 20: "PowerPC", 40: "ARM", 62: "x86-64", 183: "ARM64", 243: "RISC-V"}

func checkELF(b []byte) (int, string, bool) {
	if len(b) < 64 || b[4] < 1 || b[4] > 2 || b[5] < 1 || b[5] > 2 || b[6] != 1 {
		return 0, "", false
	}
	var bo binary.ByteOrder = le
	if b[5] == 2 {
		bo = be
	}
	note := elfMachines[bo.Uint16(b[18:])]
	// Таблица разделов обычно стоит в самом конце файла.
	var off uint64
	var size, n int
	if b[4] == 1 {
		off, size, n = uint64(bo.Uint32(b[32:])), int(bo.Uint16(b[46:])), int(bo.Uint16(b[48:]))
	} else {
		off, size, n = bo.Uint64(b[40:]), int(bo.Uint16(b[58:])), int(bo.Uint16(b[60:]))
	}
	if off == 0 || off > uint64(len(b)) {
		return 0, note, true
	}
	return whole(b, int(off)+size*n), note, true
}

func checkPE(b []byte) (int, string, bool) {
	if len(b) < 64 {
		return 0, "", false
	}
	p := int(le.Uint32(b[60:]))
	if p < 64 || p > 4096 || p+24 > len(b) || string(b[p:p+4]) != "PE\x00\x00" {
		return 0, "", false
	}
	note := map[uint16]string{0x14c: "x86", 0x8664: "x86-64", 0xaa64: "ARM64"}[le.Uint16(b[p+4:])]
	if le.Uint16(b[p+22:])&0x2000 != 0 {
		note = strings.TrimSpace("DLL " + note)
	}
	return 0, note, true // подпись и установщики лежат после разделов, конец не угадать
}

func checkMachO(b []byte) (int, string, bool) {
	if len(b) < 32 {
		return 0, "", false
	}
	note, ok := map[uint32]string{0x01000007: "x86-64", 0x0100000c: "ARM64"}[le.Uint32(b[4:])]
	return 0, note, ok && le.Uint32(b[12:]) <= 12
}

// checkFat: одна программа для нескольких процессоров.
func checkFat(b []byte) (int, string, bool) {
	n := 0
	if len(b) >= 8 {
		n = int(b[7])
	}
	if n < 1 || n > 10 || len(b) < 8+20*n { // у классов Java здесь версия, от 45
		return 0, "", false
	}
	end := 0
	for p := 8; p < 8+20*n; p += 20 {
		end = max(end, int(be.Uint32(b[p+8:]))+int(be.Uint32(b[p+12:])))
	}
	return whole(b, end), "универсальная", true
}

func checkUImage(b []byte) (int, string, bool) {
	if len(b) < 64 {
		return 0, "", false
	}
	return whole(b, 64+int(be.Uint32(b[12:]))), clean(string(bytes.TrimRight(b[32:64], "\x00")), 32), b[28] < 40 && b[31] < 10
}

func checkTRX(b []byte) (int, string, bool) {
	if len(b) < 28 {
		return 0, "", false
	}
	n, v := int(le.Uint32(b[4:])), le.Uint16(b[14:])
	return whole(b, n), "", n >= 28 && (v == 1 || v == 2)
}

func checkDTB(b []byte) (int, string, bool) {
	if len(b) < 40 {
		return 0, "", false
	}
	n, v := int(be.Uint32(b[4:])), be.Uint32(b[20:])
	return whole(b, n), "", n >= 40 && v >= 1 && v <= 17
}

func checkSquashFS(b []byte) (int, string, bool) {
	if len(b) < 96 || le.Uint16(b[28:]) != 4 {
		return 0, "", false
	}
	n := le.Uint64(b[40:])
	if n < 96 || n > 1<<40 {
		return 0, "", false
	}
	return whole(b, int(n)), "файлов: " + itoa(int(le.Uint32(b[4:]))), true
}

func checkPEM(private bool) func([]byte) (int, string, bool) {
	return func(b []byte) (int, string, bool) {
		head := b[:min(len(b), 80)]
		i := bytes.Index(head[11:], []byte("-----"))
		if i <= 0 {
			return 0, "", false
		}
		label := string(head[11 : 11+i])
		if strings.Trim(label, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ") != "" || strings.Contains(label, "PRIVATE KEY") != private {
			return 0, "", false
		}
		foot := []byte("-----END " + label + "-----")
		j := bytes.Index(b[:min(len(b), 64<<10)], foot)
		if j < 0 {
			return 0, "", false // одно упоминание в тексте или программе ключом не считаем
		}
		return j + len(foot), label, true
	}
}

// whole возвращает размер, если файл помещается целиком, иначе 0.
func whole(b []byte, n int) int {
	if n <= 0 || n > len(b) {
		return 0
	}
	return n
}
