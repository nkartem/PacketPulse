//go:build darwin

package collector

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
		m.emit(&store.Event{Time: t0, Kind: ownKind, Read: true, Details: &d})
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

func TestClaimsAgent(t *testing.T) {
	if exe, _ := os.Executable(); claimsAgent(exe) || claimsAgent("") || claimsAgent("/bin/ls") {
		t.Error("это не агент")
	}
}
