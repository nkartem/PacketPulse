package wire

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeSrc struct{}

func (f *fakeSrc) Stop()        {}
func (f *fakeSrc) Dropped() int { return 3 }

type testRec struct {
	*Recorder
	add   func(*Frame) error
	fail  func(error)
	notes []string
	free  atomic.Uint64
	dir   string
}

func newTestRec(t *testing.T) *testRec {
	tr := &testRec{dir: t.TempDir()}
	tr.free.Store(1 << 40)
	tr.Recorder = &Recorder{dir: tr.dir,
		open: func(_ LiveOptions, add func(*Frame) error, fail func(error)) (recSource, error) {
			tr.add, tr.fail = add, fail
			return &fakeSrc{}, nil
		},
		free:   func(string) uint64 { return tr.free.Load() },
		notify: func(s string) { tr.notes = append(tr.notes, s) },
	}
	t.Cleanup(tr.Stop)
	return tr
}

func recFrame(n int) *Frame {
	return &Frame{Time: time.Unix(1700000000, 0), Iface: "en0", Link: LinkEthernet, OrigLen: n, Data: make([]byte, n)}
}

func opts(o RecordOptions) RecordOptions {
	o.Ifaces = []string{"en0"}
	if o.LimitMB == 0 {
		o.LimitMB = recMinMB
	}
	return o
}

func (tr *testRec) read(t *testing.T, name string) (n int) {
	t.Helper()
	f, size, err := tr.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := ReadCapture(io.LimitReader(f, size), func(*Frame) error { n++; return nil }); err != nil {
		t.Errorf("%s не читается: %v", name, err)
	}
	return n
}

// Кольцо: старые файлы удаляются, место не превышено, новое остаётся.
func TestRecordRing(t *testing.T) {
	tr := newTestRec(t)
	if err := tr.Start(opts(RecordOptions{Ring: true})); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(tr.Start(opts(RecordOptions{})), ErrRecRunning) {
		t.Error("вторую запись начинать нельзя")
	}
	const size = 200_000
	for range 600 { // 120 МБ при пределе 50
		if err := tr.add(recFrame(size)); err != nil {
			t.Fatal(err)
		}
	}
	st := tr.Status()
	if !st.Running || st.Packets != 600 || st.Removed == 0 || st.Total > recMinMB<<20 || st.Bytes > recMinMB<<20 {
		t.Errorf("во время записи: %+v", st)
	}
	cur := st.Files[0]
	if !cur.Current || !errors.Is(tr.Delete(cur.Name), ErrRecCurrent) {
		t.Errorf("текущий файл удалять нельзя: %+v", cur)
	}
	old := st.Files[len(st.Files)-1].Name
	if err := tr.Delete(old); err != nil {
		t.Error(err)
	}
	tr.Stop()
	st = tr.Status()
	if st.Running || st.Reason != recByUser || st.Failed || len(tr.notes) != 0 {
		t.Errorf("после остановки: %+v %v", st, tr.notes)
	}
	total := 0
	for _, f := range st.Files {
		total += tr.read(t, f.Name)
	}
	if total < 180 || total > 262 {
		t.Errorf("осталось пакетов: %d", total)
	}
	if tr.add(recFrame(10)) == nil {
		t.Error("после остановки писать некуда")
	}
	fi, err := os.Stat(filepath.Join(tr.dir, "captures", st.Files[0].Name))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("права файла: %v %v", fi, err)
	}
	if fi, _ := os.Stat(filepath.Join(tr.dir, "captures")); fi.Mode().Perm() != 0o700 {
		t.Errorf("права папки: %v", fi.Mode())
	}
}

func TestRecordStopsItself(t *testing.T) {
	for name, c := range map[string]struct {
		o      RecordOptions
		do     func(tr *testRec)
		reason string
		failed bool
	}{
		"место": {RecordOptions{}, func(tr *testRec) {
			for tr.add(recFrame(200_000)) == nil {
			}
		}, recByLimit, false},
		"время":  {RecordOptions{Hours: 2}, func(tr *testRec) { tr.pass(2 * time.Hour) }, recByTime, false},
		"диск":   {RecordOptions{}, func(tr *testRec) { tr.free.Store(1 << 20); tr.pass(time.Second) }, recByDisk, true},
		"ошибка": {RecordOptions{}, func(tr *testRec) { tr.fail(errors.New("en0: нет карты")) }, "Запись остановлена: en0: нет карты", true},
	} {
		tr := newTestRec(t)
		if err := tr.Start(opts(c.o)); err != nil {
			t.Fatal(err)
		}
		c.do(tr)
		st := tr.Status()
		if st.Running || st.Reason != c.reason || st.Failed != c.failed || len(tr.notes) != 1 {
			t.Errorf("%s: %+v %v", name, st, tr.notes)
		}
		if st.Total > recMinMB<<20 {
			t.Errorf("%s: занято %d", name, st.Total)
		}
	}
}

func (tr *testRec) pass(d time.Duration) {
	tr.Recorder.mu.Lock()
	c := tr.cur
	tr.Recorder.mu.Unlock()
	if reason, own := c.tick(c.started.Add(d), true); reason != "" {
		c.finish(reason, own)
	}
}

// Файл исчез посреди записи с двух карт: запись останавливается, агент жив.
func TestRecordFolderLost(t *testing.T) {
	tr := newTestRec(t)
	if err := tr.Start(opts(RecordOptions{Ring: true})); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(filepath.Join(tr.dir, "captures"))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for tr.add(recFrame(200_000)) == nil {
			}
		})
	}
	wg.Wait()
	if st := tr.Status(); st.Running || !st.Failed || st.Reason == "" {
		t.Errorf("%+v", st)
	}
}

func TestRecordHeadersOnly(t *testing.T) {
	tr := newTestRec(t)
	if err := tr.Start(opts(RecordOptions{Headers: true})); err != nil {
		t.Fatal(err)
	}
	pk := recFrame(1500)
	pk.Link = LinkPktap
	pk.Data[0] = 100 // длина заголовка PKTAP
	for f, want := range map[*Frame]int{recFrame(1500): 128, recFrame(60): 60, pk: 228} {
		if got := len(cutToHeaders(f)); got != want {
			t.Errorf("осталось %d байт, нужно %d", got, want)
		}
	}
	tr.add(recFrame(1500))
	tr.Stop()
	f, _, err := tr.Open(tr.Status().Files[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ReadCapture(f, func(f *Frame) error {
		if len(f.Data) != 128 || f.OrigLen != 1500 {
			t.Errorf("в файле %d байт, было %d", len(f.Data), f.OrigLen)
		}
		return nil
	})
}

func TestRecordRefuses(t *testing.T) {
	tr := newTestRec(t)
	for name, o := range map[string]RecordOptions{
		"мало места":  {LimitMB: 1},
		"много места": {LimitMB: recMaxMB + 1},
		"время":       {LimitMB: 100, Hours: -1},
	} {
		if tr.Start(o) == nil {
			t.Errorf("%s: запись началась", name)
		}
	}
	tr.free.Store(1 << 20)
	if tr.Start(opts(RecordOptions{})) == nil {
		t.Error("на полном диске запись началась")
	}
}

// Имя файла приходит из запроса, а папка принадлежит пользователю.
func TestRecordFilesStayInside(t *testing.T) {
	tr := newTestRec(t)
	secret := filepath.Join(tr.dir, "secret")
	os.WriteFile(secret, []byte("x"), 0o600)
	caps := filepath.Join(tr.dir, "captures")
	os.Mkdir(caps, 0o700)
	const link = "rec-20260101-000000-0001.pcapng"
	if err := os.Symlink("../secret", filepath.Join(caps, link)); err != nil {
		t.Skip(err)
	}
	const hard = "rec-20260101-000000-0003.pcapng"
	if err := os.Link(secret, filepath.Join(caps, hard)); err != nil {
		t.Skip(err)
	}
	for _, n := range []string{hard, link, "../secret", "secret", "", "rec-20260101-000000-0001.pcapng/../../secret", "rec-20260101-000000-0002.pcapng"} {
		if _, _, err := tr.Open(n); !errors.Is(err, ErrRecNoFile) {
			t.Errorf("%q открылся: %v", n, err)
		}
	}
	if tr.Delete("../secret") == nil {
		t.Error("удалился файл снаружи")
	}
	os.Remove(filepath.Join(caps, hard))
	if len(tr.Status().Files) != 0 {
		t.Errorf("ссылка в списке: %+v", tr.Status().Files)
	}
	// Вся папка подменена ссылкой наружу.
	os.RemoveAll(caps)
	os.Symlink(t.TempDir(), caps)
	if tr.Start(opts(RecordOptions{})) == nil {
		t.Error("запись ушла по ссылке")
	}
	if _, err := os.Stat(secret); err != nil {
		t.Error(err)
	}
}

func TestRecordTextsTranslated(t *testing.T) {
	d := loadDict(t)
	for _, s := range []string{recByUser, recByLimit, recByTime, recByDisk, ErrRecRunning.Error(), ErrRecNoFile.Error(), ErrRecCurrent.Error(),
		"размер записи: от 50 МБ до 100 ГБ", "время записи: не больше 744 часов", "на диске меньше 2 ГБ свободного места", "папка для записи: x", "файл записи: x",
		"папка для записи не задана", "Долгая запись трафика"} {
		if left := d.leftover(s); strings.TrimSpace(left) != "" {
			t.Errorf("нет перевода для %q в %q", left, s)
		}
	}
}
