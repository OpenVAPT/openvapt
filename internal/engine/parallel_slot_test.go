package engine

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// m9: a timed-out check that ignores its context keeps its --parallel slot
// until it really returns, so real concurrency never exceeds --parallel.
func TestTimedOutCheckHoldsItsSlot(t *testing.T) {
	defer func(d time.Duration) { abandonGrace = d }(abandonGrace)
	abandonGrace = 5 * time.Second
	var running, peak atomic.Int32
	deaf := func(id string) *check.Check {
		return &check.Check{ID: id, Title: id, Run: func(context.Context, sys.System) []check.Result {
			n := running.Add(1)
			for {
				if p := peak.Load(); n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(250 * time.Millisecond) // ignores its context
			running.Add(-1)
			return []check.Result{check.PassR(id, "late")}
		}}
	}
	// The same slot discipline as Run: one slot, taken around runOne.
	sem := make(chan struct{}, 1)
	var wg sync.WaitGroup
	findings := make([]string, 4)
	for i := range findings {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			f := runOne(context.Background(), &sys.Fake{}, deaf("T-DEAF"), 20*time.Millisecond)
			findings[i] = f.Status + ": " + f.Results[0].Message
		}()
	}
	wg.Wait()
	if p := peak.Load(); p != 1 {
		t.Fatalf("with one slot, %d deaf checks ran at once", p)
	}
	for _, f := range findings {
		if !strings.HasPrefix(f, "error: timed out") || strings.Contains(f, "left running") {
			t.Errorf("want a plain timeout for a check that stopped within the grace period, got %q", f)
		}
	}
}

// The wait for an abandoned check is bounded, so a check stuck for good
// cannot stall the scan.
func TestAbandonGraceIsBounded(t *testing.T) {
	defer func(d time.Duration) { abandonGrace = d }(abandonGrace)
	abandonGrace = 50 * time.Millisecond
	block := make(chan struct{})
	defer close(block)
	stuck := &check.Check{ID: "T-STUCK", Title: "Stuck", Run: func(context.Context, sys.System) []check.Result { <-block; return nil }}
	start := time.Now()
	f := runOne(context.Background(), &sys.Fake{}, stuck, 20*time.Millisecond)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("runOne waited %s for a stuck check", d)
	}
	if !strings.Contains(f.Results[0].Message, "left running") {
		t.Errorf("message should say the check was left running: %q", f.Results[0].Message)
	}
}
