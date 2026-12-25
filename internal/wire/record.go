package wire

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Долгая запись трафика на диск, как tcpdump -C -W: пакеты пишутся в файлы
// .pcapng одного размера, а когда место, которое дал владелец, кончается,
// самые старые файлы удаляются (или запись останавливается).
//
// Агент может работать от root, а папка принадлежит пользователю, поэтому все
// обращения к файлам идут через os.Root: ссылка в папке не уведёт запись наружу.

const (
	recMinMB      = 50
	recMaxMB      = 100 << 10 // 100 ГБ
	recMaxHours   = 24 * 31
	recFileMax    = 100 << 20 // такой файл ещё открывается на вкладке «Пакеты»
	recFree       = 2 << 30   // столько свободного места оставляем системе
	recHeaderSnap = 128       // «только заголовки»: байт от каждого пакета
	recMaxList    = 5000
)

var (
	reRecName     = regexp.MustCompile(`^rec-\d{8}-\d{6}-\d{4,6}\.pcapng$`)
	errRecStopped = errors.New("запись остановлена")

	ErrRecRunning = errors.New("запись уже идёт")
	ErrRecNoFile  = errors.New("такого файла записи нет")
	ErrRecCurrent = errors.New("в этот файл сейчас идёт запись: сначала остановите её")
)

// Почему запись закончилась.
const (
	recByUser  = "Запись остановлена."
	recByLimit = "Запись остановлена: заполнено всё место, которое вы для неё дали."
	recByTime  = "Запись остановлена: вышло заданное время."
	recByDisk  = "Запись остановлена: на диске осталось мало места."
)

// RecordOptions — настройки долгой записи.
type RecordOptions struct {
	LiveOptions
	LimitMB int  `json:"limitMB"` // сколько места можно занять
	Hours   int  `json:"hours"`   // 0 — без ограничения
	Ring    bool `json:"ring"`    // место кончилось: удалять старые файлы, а не останавливаться
	Headers bool `json:"headers"` // только заголовки пакетов
}

// recSource — откуда идут пакеты: захват или тест.
type recSource interface {
	Stop()
	Dropped() int
}

// Recorder ведёт долгую запись. Одновременно идёт не больше одной.
type Recorder struct {
	mu     sync.Mutex
	dir    string
	cur    *recording // последняя запись, в том числе законченная
	notify func(text string)

	open func(o LiveOptions, add func(*Frame) error, fail func(error)) (recSource, error)
	free func(dir string) uint64
}

// Rec — запись агента.
var Rec = &Recorder{open: openRecord, free: freeSpace}

type recPart struct {
	name string
	size int64
}

type recording struct {
	r        *Recorder
	root     *os.Root
	opt      RecordOptions
	limit    int64
	fileMax  int64
	started  time.Time
	prefix   string
	src      recSource
	finished chan struct{}

	mu      sync.Mutex
	stopped time.Time
	reason  string
	failed  bool
	parts   []recPart // законченные файлы, старые первыми
	name    string
	file    *os.File
	w       *ngWriter
	seq     int
	packets int64
	removed int // сколько старых файлов удалено
	dropped int
}

// Setup задаёт папку и то, как сообщить, что запись остановилась сама.
func (r *Recorder) Setup(dir string, notify func(text string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if dir != "" {
		r.dir = dir
	}
	if notify != nil {
		r.notify = notify
	}
}

// folder открывает папку записей; create — создать, если её нет.
func (r *Recorder) folder(create bool) (*os.Root, error) {
	r.mu.Lock()
	dir := r.dir
	r.mu.Unlock()
	if dir == "" {
		return nil, errors.New("папка для записи не задана")
	}
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	base, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	const sub = "captures"
	if create {
		if err := base.Mkdir(sub, 0o700); err == nil {
			// Папку между созданием и открытием могли подменить: отдаём
			// пользователю только ту, что создали сами.
			if d, err := base.OpenFile(sub, os.O_RDONLY|openSafe, 0); err == nil {
				if fi, err := d.Stat(); err == nil && fi.IsDir() && isMine(fi) {
					giveToUser(d)
				}
				d.Close()
			}
		} else if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	return base.OpenRoot(sub)
}

// giveToUser отдаёт папку тому, кто запустил агента через sudo.
func giveToUser(f *os.File) {
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if os.Geteuid() == 0 && err1 == nil && err2 == nil {
		f.Chown(uid, gid)
	}
}

// Start начинает запись.
func (r *Recorder) Start(o RecordOptions) error {
	if o.LimitMB < recMinMB || o.LimitMB > recMaxMB {
		return fmt.Errorf("размер записи: от %d МБ до %d ГБ", recMinMB, recMaxMB>>10)
	}
	if o.Hours < 0 || o.Hours > recMaxHours {
		return fmt.Errorf("время записи: не больше %d часов", recMaxHours)
	}
	o.Snaplen = MaxFrameSize
	if o.Headers {
		o.Snaplen = recHeaderSnap
		if o.Pktap {
			o.Snaplen += 256 // заголовок с именем программы идёт перед пакетом
		}
	}
	if r.Running() {
		return ErrRecRunning
	}
	root, err := r.folder(true)
	if err != nil {
		return fmt.Errorf("папка для записи: %w", err)
	}
	now := time.Now()
	c := &recording{r: r, root: root, opt: o, limit: int64(o.LimitMB) << 20, started: now,
		prefix: "rec-" + now.Format("20060102-150405"), finished: make(chan struct{})}
	c.fileMax = min(c.limit/10, recFileMax)
	if r.free(root.Name()) < recFree {
		root.Close()
		return errors.New("на диске меньше 2 ГБ свободного места")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur != nil && r.cur.running() {
		root.Close()
		return ErrRecRunning
	}
	c.mu.Lock() // пакеты подождут, пока запись не готова
	defer c.mu.Unlock()
	src, err := r.open(o.LiveOptions, c.add, func(err error) { c.finish("Запись остановлена: "+err.Error(), true) })
	if err != nil {
		root.Close()
		return err
	}
	c.src = src
	if err := c.next(); err != nil {
		c.stopped, c.failed = now, true
		go src.Stop()
		root.Close()
		return fmt.Errorf("файл записи: %w", err)
	}
	r.cur = c
	go c.watch()
	return nil
}

// Stop останавливает запись и дожидается, пока файл будет закрыт.
func (r *Recorder) Stop() {
	r.mu.Lock()
	c := r.cur
	r.mu.Unlock()
	if c != nil {
		c.finish(recByUser, false)
		c.src.Stop()
	}
}

func (r *Recorder) Running() bool {
	r.mu.Lock()
	c := r.cur
	r.mu.Unlock()
	return c != nil && c.running()
}

func (c *recording) running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopped.IsZero()
}

// next закрывает файл и начинает следующий. Вызывать под c.mu.
func (c *recording) next() error {
	if err := c.closeFile(); err != nil {
		return err
	}
	if c.opt.Ring {
		for len(c.parts) > 0 && c.used()+c.fileMax > c.limit {
			if err := c.root.Remove(c.parts[0].name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err // не удалили — место не освободилось, дальше писать нельзя
			}
			c.parts = c.parts[1:]
			c.removed++
		}
	}
	c.seq++
	name := fmt.Sprintf("%s-%04d.pcapng", c.prefix, c.seq)
	f, err := c.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// Хозяин файла всегда тот же, что у папки: по нему Open узнаёт свои записи.
	dir, err := c.root.Stat(".")
	if err == nil {
		err = giveLike(f, dir)
	}
	if err != nil {
		f.Close()
		c.root.Remove(name)
		return err
	}
	c.name, c.file, c.w = name, f, newNgWriter(f)
	return nil
}

func (c *recording) closeFile() error {
	if c.file == nil {
		return nil
	}
	err := errors.Join(c.w.Flush(), c.file.Close())
	c.parts = append(c.parts, recPart{c.name, c.w.n})
	c.file, c.w, c.name = nil, nil, ""
	return err
}

// used: сколько места занимает эта запись. Вызывать под c.mu.
func (c *recording) used() int64 {
	var n int64
	for _, p := range c.parts {
		n += p.size
	}
	if c.w != nil {
		n += c.w.n
	}
	return n
}

// add пишет пакет в файл.
func (c *recording) add(f *Frame) error {
	if c.opt.Headers {
		f.Data = cutToHeaders(f)
	}
	c.mu.Lock()
	if !c.stopped.IsZero() {
		c.mu.Unlock()
		return errRecStopped
	}
	size := int64(len(f.Data)) + 128 // с запасом на заголовки блоков
	var err error
	reason := ""
	if !c.opt.Ring && c.used()+size > c.limit {
		reason = recByLimit
	} else if c.w.n+size > c.fileMax {
		err = c.next()
	}
	if err == nil && reason == "" {
		if err = c.w.Write(f); err == nil {
			c.packets++
		}
	}
	if err != nil {
		reason = "Запись остановлена: " + err.Error()
	}
	if reason == "" {
		c.mu.Unlock()
		return nil
	}
	// Останавливаем, не отпуская mu: файла может уже не быть, а пакеты с другой
	// карты ждут своей очереди.
	reason = c.finishLocked(reason, true)
	c.mu.Unlock()
	c.tell(reason, true)
	return errRecStopped
}

// cutToHeaders оставляет начало пакета. У PKTAP перед ним стоит свой заголовок.
func cutToHeaders(f *Frame) []byte {
	n := recHeaderSnap
	if f.Link == LinkPktap && len(f.Data) >= 4 {
		n += int(min(binary.LittleEndian.Uint32(f.Data), 256))
	}
	return f.Data[:min(n, len(f.Data))]
}

// finish заканчивает запись. Захват останавливает отдельная горутина: finish
// вызывают и из самого чтения пакетов.
func (c *recording) finish(reason string, own bool) {
	c.mu.Lock()
	if !c.stopped.IsZero() {
		c.mu.Unlock()
		return
	}
	reason = c.finishLocked(reason, own)
	c.mu.Unlock()
	c.tell(reason, own)
}

// finishLocked закрывает файл идущей записи. Вызывать под c.mu.
func (c *recording) finishLocked(reason string, own bool) string {
	c.stopped, c.reason = time.Now(), reason
	if err := c.closeFile(); err != nil {
		c.reason, c.failed = "Запись остановлена: "+err.Error(), true
	}
	c.failed = c.failed || own && reason != recByTime && reason != recByLimit
	c.root.Close()
	close(c.finished)
	go c.src.Stop()
	return c.reason
}

// tell сообщает о записи, которая остановилась сама.
func (c *recording) tell(reason string, own bool) {
	c.r.mu.Lock()
	notify := c.r.notify
	c.r.mu.Unlock()
	if own && notify != nil {
		notify(reason)
	}
}

// watch раз в секунду сбрасывает файл на диск и проверяет время и место.
func (c *recording) watch() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for i := 0; ; i++ {
		select {
		case <-c.finished:
			return
		case now := <-t.C:
			if reason, own := c.tick(now, i%5 == 0); reason != "" {
				c.finish(reason, own)
				return
			}
		}
	}
}

func (c *recording) tick(now time.Time, disk bool) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.stopped.IsZero() {
		return "", false
	}
	c.dropped = c.src.Dropped()
	if err := c.w.Flush(); err != nil {
		return "Запись остановлена: " + err.Error(), true
	}
	if c.opt.Hours > 0 && now.Sub(c.started) >= time.Duration(c.opt.Hours)*time.Hour {
		return recByTime, true
	}
	if disk && c.r.free(c.root.Name()) < recFree {
		return recByDisk, true
	}
	return "", false
}

// ---------- состояние и файлы ----------

// RecordFile — один файл на диске.
type RecordFile struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Time    time.Time `json:"time"` // последнее изменение
	Current bool      `json:"current,omitempty"`
}

// RecordStatus — состояние записи для страницы.
type RecordStatus struct {
	Supported bool           `json:"supported"`
	Running   bool           `json:"running"`
	Started   *time.Time     `json:"started,omitempty"`
	Stopped   *time.Time     `json:"stopped,omitempty"`
	Reason    string         `json:"reason,omitempty"`
	Failed    bool           `json:"failed,omitempty"`
	Options   *RecordOptions `json:"options,omitempty"`
	Packets   int64          `json:"packets"`
	Bytes     int64          `json:"bytes"`
	Dropped   int            `json:"dropped"`
	Removed   int            `json:"removed"`
	Dir       string         `json:"dir"`
	Files     []RecordFile   `json:"files"`
	Total     int64          `json:"total"` // вся папка
	Error     string         `json:"error,omitempty"`
}

func (r *Recorder) Status() RecordStatus {
	r.mu.Lock()
	c, dir := r.cur, r.dir
	r.mu.Unlock()
	st := RecordStatus{Supported: LiveSupported, Dir: dir + string(os.PathSeparator) + "captures", Files: []RecordFile{}}
	current := ""
	if c != nil {
		c.mu.Lock()
		started, stopped, opt := c.started, c.stopped, c.opt
		st.Running, st.Started, st.Options = stopped.IsZero(), &started, &opt
		if !st.Running {
			st.Stopped = &stopped
		}
		st.Reason, st.Failed, st.Packets, st.Bytes = c.reason, c.failed, c.packets, c.used()
		st.Dropped, st.Removed = c.dropped, c.removed
		current = c.name
		c.mu.Unlock()
	}
	files, err := r.files()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		st.Error = err.Error()
	}
	for _, f := range files {
		f.Current = f.Name == current
		st.Total += f.Size
		st.Files = append(st.Files, f)
	}
	return st
}

func (r *Recorder) files() ([]RecordFile, error) {
	root, err := r.folder(false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	list, err := d.ReadDir(recMaxList)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var res []RecordFile
	for _, e := range list {
		if !reRecName.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		if fi, err := e.Info(); err == nil {
			res = append(res, RecordFile{Name: e.Name(), Size: fi.Size(), Time: fi.ModTime()})
		}
	}
	slices.SortFunc(res, func(a, b RecordFile) int { return cmp.Compare(b.Name, a.Name) }) // новые первыми
	return res, nil
}

// Open открывает файл записи для чтения.
func (r *Recorder) Open(name string) (*os.File, int64, error) {
	if !reRecName.MatchString(name) {
		return nil, 0, ErrRecNoFile
	}
	root, err := r.folder(false)
	if err != nil {
		return nil, 0, ErrRecNoFile
	}
	defer root.Close()
	// Папка может принадлежать пользователю, а агент работать от root. Вместо
	// записи могли подложить ссылку, канал или жёсткую ссылку на чужой файл,
	// поэтому отдаём только файлы хозяина папки.
	dir, err := root.Stat(".")
	if err != nil {
		return nil, 0, ErrRecNoFile
	}
	f, err := root.OpenFile(name, os.O_RDONLY|openSafe, 0)
	if err != nil {
		return nil, 0, ErrRecNoFile
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !singleLink(fi) || !sameOwner(fi, dir) {
		f.Close()
		return nil, 0, ErrRecNoFile
	}
	return f, fi.Size(), nil
}

// Delete удаляет файл записи.
func (r *Recorder) Delete(name string) error {
	if !reRecName.MatchString(name) {
		return ErrRecNoFile
	}
	root, err := r.folder(false) // до c.mu: folder берёт r.mu
	if err != nil {
		return ErrRecNoFile
	}
	defer root.Close()
	r.mu.Lock()
	c := r.cur
	r.mu.Unlock()
	if c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.name == name {
			return ErrRecCurrent
		}
	}
	if err := root.Remove(name); errors.Is(err, fs.ErrNotExist) {
		return ErrRecNoFile
	} else if err != nil {
		return err
	}
	if c != nil {
		c.parts = slices.DeleteFunc(c.parts, func(p recPart) bool { return p.name == name })
	}
	return nil
}

// trimFilter: фильтр захвата хранится без лишних пробелов.
func trimFilter(o *LiveOptions) error {
	o.Filter = strings.TrimSpace(o.Filter)
	if err := CheckBPF(o.Filter); err != nil {
		return fmt.Errorf("фильтр захвата: %w", err)
	}
	return nil
}
