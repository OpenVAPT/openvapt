package network

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// The network checks that judge services from systemd units use the same
// gap rule as the host and web checks (collect.UnitsGap): a truncated unit
// file, like units beyond the read limit, turns a Skip into Incomplete.
func TestUnitsGapMakesNetworkChecksIncomplete(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{"/usr/lib/systemd/system/pkg.service": "[Service]\nExecStart=/usr/bin/pkg\n"}
	skip := func(context.Context, sys.System) []check.Result {
		return []check.Result{check.SkipR("x", "nothing found"), check.FailR("y", "bad"), check.PassR("z", "good")}
	}
	if rs := withUnitsGap(skip)(ctx, &sys.Fake{Files: files}); len(rs) != 3 || rs[0].Status != check.Skip {
		t.Fatalf("a whole unit view must leave the results alone: %+v", rs)
	}
	many := &sys.Fake{Files: map[string]string{}}
	for i := 0; i < 600; i++ {
		many.Files[fmt.Sprintf("/usr/lib/systemd/system/u%04d.service", i)] = "[Service]\nExecStart=/usr/bin/x\n"
	}
	for name, f := range map[string]*sys.Fake{
		"truncated unit":         {Files: files, IncompleteFiles: map[string]bool{"/usr/lib/systemd/system/pkg.service": true}},
		"units beyond the limit": many,
	} {
		rs := withUnitsGap(skip)(ctx, f)
		if len(rs) != 3 || rs[0].Status != check.Fail || rs[1].Status != check.Pass {
			t.Fatalf("%s: the Skip must go and Fail and Pass must stay: %+v", name, rs)
		}
		last := rs[2]
		if last.Status != check.Incomplete || len(last.Evidence) == 0 {
			t.Fatalf("%s: want one Incomplete result with the gap as evidence, got %+v", name, last)
		}
		if name == "truncated unit" && !strings.Contains(strings.Join(last.Evidence, " "), "pkg.service") {
			t.Errorf("the truncated unit is not named: %v", last.Evidence)
		}
		// The registered checks are wired through the wrapper.
		for _, run := range []func(context.Context, sys.System) []check.Result{monitoringRun, remoteDesktopRun, aiConfigRun, mcpRun} {
			got := withUnitsGap(run)(ctx, f)
			if n := len(got); n == 0 || got[n-1].Status != check.Incomplete {
				t.Errorf("%s: a real check did not end Incomplete: %+v", name, got)
			}
			for _, r := range got {
				if r.Status == check.Skip {
					t.Errorf("%s: a Skip survived a partial unit view: %+v", name, r)
				}
			}
		}
	}
}
