//go:build darwin

package collector

import (
	"context"
	"encoding/json"
	"os"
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
	alive := store.EventDetails{App: "x", PIDs: []int{os.Getpid()}}
	for _, d := range []store.EventDetails{alive, gone} {
		m.emit(&store.Event{Time: time.Now(), Kind: suspectKind, Read: true, Details: &d})
	}
	m.bg.Wait()
	for id := int64(1); id <= 2; id++ {
		e, err := st.Event(id)
		if err != nil {
			t.Fatal(err)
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
