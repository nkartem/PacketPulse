package collector

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

func fakeSpeed(t *testing.T, h http.HandlerFunc) *speedTest {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	s := newSpeedTest()
	s.base, s.length, s.warmup = srv.URL, 400*time.Millisecond, 100*time.Millisecond
	s.down, s.up, s.chunkDn, s.chunkUp = 8_000_000, 4_000_000, 1_000_000, 500_000
	s.ping = func(context.Context) (time.Duration, bool) { return 12 * time.Millisecond, true }
	return s
}

func speedServer(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		io.Copy(io.Discard, r.Body)
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
	w.Header().Set("Content-Length", strconv.Itoa(n))
	w.Write(make([]byte, n))
}

func TestSpeedRun(t *testing.T) {
	s := fakeSpeed(t, speedServer)
	phases := map[string]bool{}
	s.live = func(p string, _ float64) { phases[p] = true }
	r, err := s.run(t.Context())
	if err != nil || r.Down <= 0 || r.Up <= 0 || r.Ping != 12 || r.Loaded != 12 {
		t.Fatalf("%+v %v", r, err)
	}
	if len(phases) != 3 {
		t.Errorf("этапы: %v", phases)
	}
}

func TestSpeedErrors(t *testing.T) {
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want error
	}{
		"просит подождать": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) }, errSpeedLimit},
		"страница входа":   {func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>login") }, errSpeedAnswer},
		"перенаправление":  {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/x", 302) }, errSpeedAnswer},
		"обрыв":            {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, errSpeedNet},
	} {
		if _, err := fakeSpeed(t, c.h).run(t.Context()); err != c.want {
			t.Errorf("%s: %v, нужно %v", name, err, c.want)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := fakeSpeed(t, speedServer).run(ctx); err == nil {
		t.Error("оборванный тест не должен считаться результатом")
	}
}

func TestSpeedOf(t *testing.T) {
	marks := []speedMark{{0, 0}, {time.Second, 100_000}, {2 * time.Second, 1_100_000}, {3 * time.Second, 2_100_000}}
	if v := speedOf(marks, time.Second); v != 8 {
		t.Errorf("без разгона: %v", v)
	}
	if v := speedOf(marks[:2], time.Second); v != 0.8 {
		t.Errorf("короткий замер считается целиком: %v", v)
	}
}

func TestSpeedSchedule(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	if !(SpeedConf{}).Next(at).IsZero() {
		t.Error("выключенное расписание ничего не запускает")
	}
	cf := SpeedConf{Every: 6, Changed: at.Unix()}
	if n := cf.Next(at.Add(-time.Hour)); !n.Equal(at.Add(6 * time.Hour)) {
		t.Errorf("после включения: %v", n)
	}
	if n := cf.Next(at.Add(time.Hour)); !n.Equal(at.Add(7 * time.Hour)) {
		t.Errorf("после теста: %v", n)
	}
}

func TestStartSpeedSavesResult(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c := New(time.Minute)
	if c.StartSpeed(false) == nil {
		t.Error("агент ещё не запущен")
	}
	c.speed.ctx, c.speed.st = t.Context(), st
	c.speed.test = func() *speedTest { return fakeSpeed(t, speedServer) }
	if err := c.StartSpeed(true); err != nil {
		t.Fatal(err)
	}
	if err := c.StartSpeed(false); err != ErrSpeedBusy {
		t.Errorf("второй тест одновременно: %v", err)
	}
	c.speed.wg.Wait()
	got, err := st.Speeds(10)
	if err != nil || len(got) != 1 || !got[0].Auto || got[0].Down <= 0 || c.speedBusy() {
		t.Errorf("%+v %v %+v", got, err, c.Speed())
	}
}
