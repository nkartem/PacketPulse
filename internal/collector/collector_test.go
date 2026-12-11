package collector

import (
	"context"
	"testing"
	"time"
)

// Запрос сразу после запуска должен дождаться первого замера,
// а не отдать пустой снимок с interfaces: null.
func TestSnapshotWaitsForFirstSample(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := New(time.Minute)
	go c.Run(ctx)
	s := c.Snapshot()
	if s.Time.IsZero() || s.Interfaces == nil || s.Processes == nil {
		t.Fatalf("снимок до первого замера: time=%v interfaces=%v processes=%v", s.Time, s.Interfaces, s.Processes)
	}
}
