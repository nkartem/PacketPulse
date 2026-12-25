package wire

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

// Пределы сессии: пакеты лежат только в памяти агента.
const (
	MaxFrames    = 300_000
	MaxBytes     = 256 << 20
	MaxFrameSize = 262_144 // больше не бывает даже с jumbo-кадрами (как WTAP_MAX_PACKET_SIZE)
	filterBudget = 1500 * time.Millisecond
)

// Frame это один кадр сессии.
type Frame struct {
	No      int
	Time    time.Time
	Iface   string
	Link    int
	OrigLen int
	Data    []byte

	// заполняет сессия при добавлении
	row    Row
	net    NetKey
	stream int32 // -1 — не TCP и не UDP
	path   string
}

// Row это строка списка пакетов.
type Row struct {
	No    int     `json:"no"`
	T     float64 `json:"t"`
	Src   string  `json:"src"`
	Dst   string  `json:"dst"`
	Proto string  `json:"proto"`
	Len   int     `json:"len"`
	Info  string  `json:"info"`
	Cls   string  `json:"c"`
	Proc  string  `json:"p,omitempty"`
}

type streamKey struct {
	l4     uint8
	a, b   netip.Addr
	ap, bp uint16
}

func makeStreamKey(n NetKey) streamKey {
	a, b, ap, bp := n.Src, n.Dst, n.SPort, n.DPort
	if c := a.Compare(b); c > 0 || c == 0 && ap > bp {
		a, b, ap, bp = b, a, bp, ap
	}
	return streamKey{n.L4, a, b, ap, bp}
}

// Session это один набор пакетов: живой захват, файл или память агента.
type Session struct {
	mu       sync.Mutex
	gen      uint64
	frames   []*Frame
	bytes    int
	first    time.Time
	source   string // live, file, memory
	name     string
	filter   string // фильтр захвата (BPF)
	started  time.Time
	full     bool
	err      string
	streams  map[streamKey]int32
	nStreams [2]int32 // TCP, UDP
	paths    map[string]string
	live     stopper
	procs    bool // у пакетов есть имена программ (PKTAP)

	cmu   sync.Mutex // кэш фильтра отображения
	cache filterCache

	objects chan struct{} // извлечение файлов: по одному за раз
}

type stopper interface{ Stop() }

type filterCache struct {
	expr    string
	gen     uint64
	filter  *Filter
	scanned int
	idx     []int32
}

// Default — сессия агента.
var Default = NewSession()

func NewSession() *Session {
	return &Session{streams: map[streamKey]int32{}, paths: map[string]string{}, objects: make(chan struct{}, 1)}
}

// ErrFull: память под пакеты закончилась.
var ErrFull = errors.New("буфер пакетов заполнен")

// Reset начинает новую сессию. Живой захват, если был, останавливается.
func (s *Session) Reset(source, name, filter string) {
	s.mu.Lock()
	live := s.live
	s.live = nil
	s.gen++
	s.frames, s.bytes, s.first, s.full, s.err = nil, 0, time.Time{}, false, ""
	s.source, s.name, s.filter, s.started = source, name, filter, time.Now()
	s.streams, s.nStreams, s.paths, s.procs = map[streamKey]int32{}, [2]int32{}, map[string]string{}, false
	s.mu.Unlock()
	if live != nil {
		live.Stop()
	}
}

// Add добавляет кадр. Возвращает ErrFull, когда место кончилось.
func (s *Session) Add(f *Frame) error {
	if len(f.Data) > MaxFrameSize {
		f.Data = f.Data[:MaxFrameSize]
	}
	if f.OrigLen < len(f.Data) {
		f.OrigLen = len(f.Data)
	}
	r := Dissect(f, Ctx{Stream: -1}, false, nil)

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.frames) >= MaxFrames || s.bytes+len(f.Data) > MaxBytes {
		s.full = true
		return ErrFull
	}
	if len(s.frames) == 0 {
		s.first = f.Time
	}
	f.No = len(s.frames) + 1
	f.net = r.Net
	f.stream = -1
	if r.Net.L4 == 6 || r.Net.L4 == 17 {
		k := makeStreamKey(r.Net)
		id, ok := s.streams[k]
		if !ok {
			i := 0
			if k.l4 == 17 {
				i = 1
			}
			id = s.nStreams[i]
			s.nStreams[i]++
			s.streams[k] = id
		}
		f.stream = id
	}
	path := joinPath(r.Protos)
	if p, ok := s.paths[path]; ok {
		path = p // одна строка на все одинаковые цепочки протоколов
	} else if len(s.paths) < 10_000 {
		s.paths[path] = path
	}
	f.path = path
	f.row = Row{No: f.No, T: f.Time.Sub(s.first).Seconds(), Src: r.Src, Dst: r.Dst, Proto: r.Proto, Len: f.OrigLen, Info: r.Info, Cls: r.Class, Proc: r.Proc}
	if r.Proc != "" {
		s.procs = true
	}
	s.frames = append(s.frames, f)
	s.bytes += len(f.Data)
	return nil
}

func joinPath(p []string) string {
	n := 0
	for _, s := range p {
		n += len(s) + 1
	}
	b := make([]byte, 0, n)
	for i, s := range p {
		if i > 0 {
			b = append(b, ':')
		}
		b = append(b, s...)
	}
	return string(b)
}

// SetError запоминает ошибку живого захвата.
func (s *Session) SetError(err string) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

func (s *Session) setLive(gen uint64, l stopper) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return false
	}
	s.live = l
	return true
}

// liveDone отмечает, что захват закончился сам.
func (s *Session) liveDone(l stopper) {
	s.mu.Lock()
	if s.live == l {
		s.live = nil
	}
	s.mu.Unlock()
}

// StopLive останавливает живой захват, пакеты остаются.
func (s *Session) StopLive() {
	s.mu.Lock()
	live := s.live
	s.live = nil
	s.mu.Unlock()
	if live != nil {
		live.Stop()
	}
}

// Status — состояние сессии для страницы.
type Status struct {
	LiveSupported bool      `json:"liveSupported"`
	Running       bool      `json:"running"`
	Source        string    `json:"source"`
	Name          string    `json:"name"`
	Filter        string    `json:"filter"`
	Frames        int       `json:"frames"`
	Bytes         int       `json:"bytes"`
	Full          bool      `json:"full"`
	Error         string    `json:"error,omitempty"`
	Started       time.Time `json:"started"`
	First         time.Time `json:"first"`
	MaxFrames     int       `json:"maxFrames"`
	MaxBytes      int       `json:"maxBytes"`
	Procs         bool      `json:"procs"`
	Recording     bool      `json:"recording"` // идёт долгая запись на диск
}

func (s *Session) Status() Status {
	rec := Rec.Running()
	s.mu.Lock()
	defer s.mu.Unlock()
	return Status{LiveSupported: LiveSupported, Running: s.live != nil, Source: s.source, Name: s.name, Filter: s.filter,
		Frames: len(s.frames), Bytes: s.bytes, Full: s.full, Error: s.err, Started: s.started, First: s.first,
		MaxFrames: MaxFrames, MaxBytes: MaxBytes, Procs: s.procs, Recording: rec}
}

func (s *Session) snapshot() ([]*Frame, uint64, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.frames, s.gen, s.first
}

func (s *Session) ctx(f *Frame, first time.Time) Ctx {
	return Ctx{Stream: int(f.stream), Rel: f.Time.Sub(first).Seconds()}
}

// Matched возвращает индексы кадров, подходящих под фильтр отображения.
// Большую сессию фильтр проходит по частям: pending = true значит, что
// просмотрены ещё не все кадры и стоит спросить снова.
func (s *Session) Matched(expr string) (idx []int32, total int, pending bool, err error) {
	frames, gen, first := s.snapshot()
	s.cmu.Lock()
	defer s.cmu.Unlock()
	c := &s.cache
	if c.expr != expr || c.gen != gen || c.scanned > len(frames) {
		f, err := ParseFilter(expr)
		if err != nil {
			return nil, len(frames), false, err
		}
		*c = filterCache{expr: expr, gen: gen, filter: f}
	}
	deadline := time.Now().Add(filterBudget)
	for i := c.scanned; i < len(frames); i++ {
		if c.filter == nil {
			c.idx = append(c.idx, int32(i))
		} else {
			fr := frames[i]
			r := Dissect(fr, s.ctx(fr, first), false, c.filter.want)
			if c.filter.Match(fr, r) {
				c.idx = append(c.idx, int32(i))
			}
		}
		c.scanned = i + 1
		if i%256 == 255 && time.Now().After(deadline) {
			break
		}
	}
	return c.idx, len(frames), c.scanned < len(frames), nil
}

// PacketList — ответ для списка пакетов.
type PacketList struct {
	Status  Status       `json:"status"`
	Total   int          `json:"total"`
	Matched int          `json:"matched"`
	Pending bool         `json:"pending"`
	From    int          `json:"from"`
	Rows    []Row        `json:"rows"`
	Error   *FilterError `json:"filterError,omitempty"`
}

// List возвращает count строк, начиная с позиции from среди подходящих.
// from < 0 — последние count строк (для автопрокрутки).
func (s *Session) List(expr string, from, count int) PacketList {
	out := PacketList{Status: s.Status(), Rows: []Row{}}
	idx, total, pending, err := s.Matched(expr)
	out.Total, out.Pending = total, pending
	if err != nil {
		var fe *FilterError
		if errors.As(err, &fe) {
			out.Error = fe
		} else {
			out.Error = &FilterError{Msg: err.Error()}
		}
		return out
	}
	out.Matched = len(idx)
	count = min(max(count, 1), 2000)
	if from < 0 {
		from = max(len(idx)-count, 0)
	}
	out.From = from
	frames, _, _ := s.snapshot()
	for i := from; i < len(idx) && i < from+count; i++ {
		if int(idx[i]) < len(frames) {
			out.Rows = append(out.Rows, frames[idx[i]].row)
		}
	}
	return out
}

// Detail — один пакет целиком: дерево и байты.
type Detail struct {
	No     int     `json:"no"`
	Row    Row     `json:"row"`
	Tree   []*Node `json:"tree"`
	Data   []byte  `json:"data"`
	Stream int     `json:"stream"` // -1 нет
	L4     string  `json:"l4"`     // tcp, udp или пусто
}

func (s *Session) frame(no int) (*Frame, time.Time, error) {
	frames, _, first := s.snapshot()
	if no < 1 || no > len(frames) {
		return nil, first, ErrNoFrame
	}
	return frames[no-1], first, nil
}

func (s *Session) Detail(no int) (*Detail, error) {
	f, first, err := s.frame(no)
	if err != nil {
		return nil, err
	}
	r := Dissect(f, s.ctx(f, first), true, nil)
	d := &Detail{No: f.No, Row: f.row, Tree: r.Tree, Data: f.Data, Stream: int(f.stream)}
	switch f.net.L4 {
	case 6:
		d.L4 = "tcp"
	case 17:
		d.L4 = "udp"
	}
	return d, nil
}
