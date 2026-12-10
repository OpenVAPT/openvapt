package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func TestRunOneAbandonsHungCheck(t *testing.T) {
	defer func(d time.Duration) { abandonGrace = d }(abandonGrace)
	abandonGrace = 100 * time.Millisecond
	block := make(chan struct{})
	defer close(block)
	c := &check.Check{ID: "T-HANG", Title: "Hang", Severity: check.High, Run: func(context.Context, sys.System) []check.Result {
		<-block // ignores its context, like a blocking read
		return nil
	}}
	start := time.Now()
	f := runOne(context.Background(), &sys.Fake{}, c, 50*time.Millisecond)
	if time.Since(start) > 2*time.Second {
		t.Fatal("hung check stalled runOne")
	}
	if f.Status != string(check.Error) || !strings.Contains(f.Results[0].Message, "timed out") || !strings.Contains(f.Results[0].Message, "left running") {
		t.Fatalf("want timeout error that says the check was left running, got %+v", f)
	}
}

func TestRunOneRecoversPanicAndRedactsTarget(t *testing.T) {
	p := &check.Check{ID: "T-PANIC", Title: "Panic", Run: func(context.Context, sys.System) []check.Result { panic("boom") }}
	if f := runOne(context.Background(), &sys.Fake{}, p, time.Second); f.Status != string(check.Error) {
		t.Fatalf("panic not recovered: %+v", f)
	}
	r := &check.Check{ID: "T-TGT", Title: "Target", Run: func(context.Context, sys.System) []check.Result {
		return []check.Result{{Status: check.Fail, Target: "mysql://root:s3cretpw@127.0.0.1/db", Message: "m"}}
	}}
	f := runOne(context.Background(), &sys.Fake{}, r, time.Second)
	if strings.Contains(f.Results[0].Target, "s3cretpw") {
		t.Fatalf("target not redacted: %q", f.Results[0].Target)
	}
}

// Review 2026-12-09: a check stopped by Ctrl-C or by the scan time limit
// must not be reported as having run past its own 90 second limit.
func TestRunOneSaysWhyACheckWasStopped(t *testing.T) {
	defer func(d time.Duration) { abandonGrace = d }(abandonGrace)
	abandonGrace = 100 * time.Millisecond
	started := make(chan struct{}, 4)
	obedient := &check.Check{ID: "T-STOP", Title: "Stop", Run: func(ctx context.Context, _ sys.System) []check.Result {
		started <- struct{}{}
		<-ctx.Done()
		return []check.Result{check.PassR("x", "partial")}
	}}
	deaf := &check.Check{ID: "T-DEAF", Title: "Deaf", Run: func(context.Context, sys.System) []check.Result {
		started <- struct{}{}
		time.Sleep(300 * time.Millisecond)
		return nil
	}}
	for _, c := range []*check.Check{obedient, deaf} {
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-started; cancel() }()
		f := runOne(ctx, &sys.Fake{}, c, 90*time.Second)
		if msg := f.Results[0].Message; f.Status != string(check.Error) || !strings.Contains(msg, "interrupted") || strings.Contains(msg, "timed out") {
			t.Errorf("%s interrupted: got %s %q", c.ID, f.Status, msg)
		}

		ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
		f = runOne(ctx, &sys.Fake{}, c, 90*time.Second)
		cancel()
		if msg := f.Results[0].Message; f.Status != string(check.Error) || !strings.Contains(msg, "scan time limit") || strings.Contains(msg, "timed out") {
			t.Errorf("%s at the scan deadline: got %s %q", c.ID, f.Status, msg)
		}

		f = runOne(context.Background(), &sys.Fake{}, c, 30*time.Millisecond)
		if msg := f.Results[0].Message; !strings.Contains(msg, "timed out after 30ms") {
			t.Errorf("%s past its own limit: got %q", c.ID, msg)
		}
	}
}
