package wire

import "sort"

// Сборка данных TCP для извлечения файлов. В отличие от Follow, пакеты,
// пришедшие не по порядку, встают на своё место: иначе файл был бы испорчен.

// segment это данные одного пакета. off считается от начала соединения.
type segment struct {
	off int64
	b   []byte
	no  int
	msg bool // данные начинаются как сообщение HTTP
}

// flow это данные в одну сторону.
type flow struct {
	src, dst string
	base     uint32
	init     bool
	last     int64
	segs     []segment
	fin      bool // отправитель закончил сам
	runs     []run
	starts   []int64 // где начинаются сообщения HTTP: точки, чтобы продолжить после пропуска
}

// run это непрерывный кусок данных.
type run struct {
	off int64
	b   []byte
}

func (r run) end() int64 { return r.off + int64(len(r.b)) }

// conn это одно соединение: [0] данные от того, кто начал, [1] к нему.
type conn [2]flow

// connections раскладывает пакеты одного потока по соединениям: на тех же
// адресах и портах их может быть несколько подряд.
func connections(frames []*Frame) []*conn {
	var out []*conn
	var c *conn
	var first NetKey
	for _, fr := range frames {
		t := Dissect(fr, Ctx{Stream: -1}, false, nil).TCP
		if !t.OK {
			continue
		}
		dir := 0
		if c != nil && (fr.net.Src != first.Src || fr.net.SPort != first.SPort) {
			dir = 1
		}
		seq := t.Seq
		if t.SYN {
			seq++
		}
		if c == nil || t.SYN && c[dir].init && c[dir].base != seq {
			c = &conn{}
			out = append(out, c)
			first, dir = fr.net, 0
			c[0].src, c[0].dst = endpoint(first.Src, first.SPort), endpoint(first.Dst, first.DPort)
			c[1].src, c[1].dst = c[0].dst, c[0].src
		}
		f := &c[dir]
		if !f.init {
			f.base, f.init = seq, true
		}
		// Номера ходят по кругу в 4 ГБ, поэтому считаем от последнего.
		off := f.last + int64(int32(seq-f.base-uint32(f.last)))
		n := min(t.PayLen, len(fr.Data)-t.PayOff)
		if n > 0 && t.PayOff >= 0 {
			b := fr.Data[t.PayOff : t.PayOff+n]
			f.segs = append(f.segs, segment{off, b, fr.No, looksHTTP(b)})
			f.last = off
		}
		f.fin = f.fin || t.FIN
	}
	for _, c := range out {
		c[0].merge()
		c[1].merge()
	}
	return out
}

func (f *flow) merge() {
	sort.SliceStable(f.segs, func(i, j int) bool { return f.segs[i].off < f.segs[j].off })
	// Начало соединения не попало в захват, а первые пакеты пришли не по порядку.
	if len(f.segs) > 0 && f.segs[0].off < 0 {
		shift := f.segs[0].off
		for i := range f.segs {
			f.segs[i].off -= shift
		}
	}
	for _, s := range f.segs {
		if s.msg {
			f.starts = append(f.starts, s.off)
		}
		if n := len(f.runs); n > 0 {
			r := &f.runs[n-1]
			if s.off <= r.end() {
				if skip := r.end() - s.off; skip < int64(len(s.b)) { // начало уже было
					r.b = append(r.b, s.b[skip:]...)
				}
				continue
			}
		}
		f.runs = append(f.runs, run{s.off, append([]byte(nil), s.b...)})
	}
}

// from возвращает непрерывные данные с позиции off, nil: их нет в захвате.
func (f *flow) from(off int64) []byte {
	i := sort.Search(len(f.runs), func(i int) bool { return f.runs[i].end() > off })
	if i == len(f.runs) || f.runs[i].off > off {
		return nil
	}
	return f.runs[i].b[off-f.runs[i].off:]
}

func (f *flow) end() int64 {
	if len(f.runs) == 0 {
		return 0
	}
	return f.runs[len(f.runs)-1].end()
}

// slice собирает данные [off, end). Пропуски не заполняет, а считает: lost.
func (f *flow) slice(off, end int64) (b []byte, lost int64) {
	want := end - off
	for _, r := range f.runs {
		from, to := max(off, r.off), min(end, r.end())
		if from >= to {
			continue
		}
		part := r.b[from-r.off : to-r.off]
		if b == nil {
			b = part[:len(part):len(part)] // чаще всего кусок один, копия не нужна
		} else {
			b = append(b, part...)
		}
	}
	return b, want - int64(len(b))
}

// packet возвращает номер пакета, в котором лежит байт off.
func (f *flow) packet(off int64) int {
	i := sort.Search(len(f.segs), func(i int) bool { return f.segs[i].off > off })
	if i == 0 {
		return 0
	}
	return f.segs[i-1].no
}

// next возвращает ближайшее начало сообщения HTTP не раньше off, -1: нет.
func (f *flow) next(off int64) int64 {
	i := sort.Search(len(f.starts), func(i int) bool { return f.starts[i] >= off })
	if i == len(f.starts) {
		return -1
	}
	return f.starts[i]
}
