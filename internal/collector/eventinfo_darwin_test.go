//go:build darwin

package collector

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Подробности дописываются к уже сохранённому событию, и Run их дожидается.
func TestEventIsDescribed(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m := NewMonitor(New(time.Minute), st, false)
	m.ctx = context.Background()
	gone := store.EventDetails{App: "x", PIDs: []int{1 << 30}, Path: exe}
	alive := store.EventDetails{App: "x", PIDs: []int{os.Getpid()}, Path: pidPath(os.Getpid())}
	for _, d := range []store.EventDetails{alive, gone} {
		m.emit(&store.Event{Time: time.Now(), Kind: suspectKind, Read: true, Details: &d})
	}
	m.bg.Wait()
	for id := int64(1); id <= 2; id++ {
		e, err := st.Event(id)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[int64]string{1: "same", 2: ""}[id]; e.Details.Checked != want {
			t.Errorf("%d: %q", id, e.Details.Checked)
		}
		var card ProcCard
		if err := json.Unmarshal(e.Details.Proc, &card); err != nil {
			t.Fatalf("%d: %v", id, err)
		}
		if filepath.Base(card.Path) != filepath.Base(exe) || card.SHA256 == "" || e.Details.App != "x" || (len(card.PIDs) == 1) != (id == 1) {
			t.Errorf("%d: %+v", id, card)
		}
	}
}

// Номер закрывшейся программы мог занять другой процесс.
func TestEventProcIgnoresLaterProcess(t *testing.T) {
	c := New(time.Minute)
	if card, ok := c.eventProc(t.Context(), os.Getpid(), "", t0.AddDate(-20, 0, 0)); ok {
		t.Errorf("процесс запущен после события: %+v", card)
	}
	if card, ok := c.eventProc(t.Context(), os.Getpid(), "", time.Now()); !ok || len(card.PIDs) != 1 {
		t.Errorf("%+v", card)
	}
}

// Программа выбирает имя сама, а файл называет ядро, в том числе после execve.
func TestPathComesFromKernel(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "read x; exec /bin/cat")
	cmd.Args[0] = "/usr/bin/networkQuality"
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	pid := cmd.Process.Pid
	first := pidPath(pid)
	if first == "" || first == "/usr/bin/networkQuality" || sameFile(first, first, pidPath(pid)) != "same" {
		t.Fatalf("%q", first)
	}
	in.Write([]byte("\n"))
	for end := time.Now().Add(5 * time.Second); pidPath(pid) != "/bin/cat"; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("после exec: %q", pidPath(pid))
		}
	}
	if sameFile(first, pidPath(pid), pidPath(pid)) != "changed" || sameFile("", first, first) != "" || sameFile("", "/a", "/b") != "changed" {
		t.Error("подмена программы не замечена")
	}
	if pidPath(0) != "" || pidPath(-1) != "" {
		t.Error("неверные номера")
	}
}

func TestPipeDoesNotBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() { done <- claimsAgent(path) || fileHash(path) != "" }()
	select {
	case bad := <-done:
		if bad {
			t.Error("канал принят за файл")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("открытие канала зависло")
	}
}

func TestClaimsAgent(t *testing.T) {
	if exe, _ := os.Executable(); claimsAgent(exe) || claimsAgent("") || claimsAgent("/bin/ls") {
		t.Error("это не агент")
	}
}
