package collect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

// Any account can start processes that load many deleted files.
func TestStaleProcessNamesAreLimited(t *testing.T) {
	var maps strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&maps, "7f00-7f01 r-xp 00000000 08:01 %d /usr/lib/x%d.so (deleted)\n", i, i)
	}
	f := &sys.Fake{Files: map[string]string{}, Links: map[string]string{}}
	for pid := 10; pid < 710; pid++ {
		f.Files[fmt.Sprintf("/proc/%d/maps", pid)] = maps.String()
		f.Links[fmt.Sprintf("/proc/%d/exe", pid)] = "/usr/bin/app"
	}
	stale, _, _ := StaleProcesses(t.Context(), f)
	names := 0
	for _, p := range stale {
		names += len(p.Files)
		if !p.More || len(p.Files) > maxStaleFiles {
			t.Fatalf("%d names, more %v", len(p.Files), p.More)
		}
	}
	if len(stale) != 700 || names != maxStaleNames {
		t.Errorf("%d processes, %d names", len(stale), names)
	}
}
