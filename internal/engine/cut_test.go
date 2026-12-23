package engine

import (
	"context"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// cutting is a system on which every file search stops early.
type cutting struct {
	*sys.Fake
	n int64
}

func (c *cutting) Glob(p string) ([]string, error) {
	c.n++
	return nil, sys.ErrTooMany
}

func (c *cutting) CutSearches() int64 { return c.n }

// A check that ignores the error of a search that stopped early must not end
// as a Pass.
func TestACutSearchNeverEndsAsAPass(t *testing.T) {
	for _, search := range []bool{true, false} {
		c := &check.Check{ID: "T-1", Run: func(_ context.Context, s sys.System) []check.Result {
			if search {
				_, _ = s.Glob("/etc/cron.d/*")
			}
			return []check.Result{check.PassR("x", "fine")}
		}}
		want := string(check.Pass)
		if search {
			want = string(check.Incomplete)
		}
		if f := runOne(context.Background(), &cutting{Fake: &sys.Fake{}}, c, time.Minute); f.Status != want {
			t.Errorf("search %v: %s %+v", search, f.Status, f.Results)
		}
	}
}
