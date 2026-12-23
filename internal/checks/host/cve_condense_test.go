package host

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
)

func TestCondenseCountsEveryAdvisory(t *testing.T) {
	var found []advisoryFinding
	add := func(name string, n int, fixed bool) {
		for i := range n {
			id := fmt.Sprintf("%s-%v-%d", name, fixed, i)
			found = append(found, advisoryFinding{name: name, version: "5.15", id: id, fixed: fixed, critical: i == n-1, result: check.FailR(name, id)})
		}
	}
	add("linux", listed+40, true)
	add("linux", 900, false)
	add("curl", 2, true)
	add("vim", 1, false)
	out := condense(found, "Snapshot date", nil)
	if len(out) != listed+2+2+1 {
		t.Fatalf("got %d results", len(out))
	}
	if want := fmt.Sprintf("linux-true-%d", listed+39); out[0].Message != want {
		t.Errorf("the Critical advisory must come first, got %q", out[0].Message)
	}
	for at, want := range map[int]string{
		listed:     "linux 5.15: 40 further High or Critical advisories, including ",
		listed + 1: "linux 5.15: 900 unfixed High or Critical advisories, including linux-false-899, ",
		listed + 4: "vim 5.15: 1 unfixed High or Critical advisory, including vim-false-0",
	} {
		if !strings.HasPrefix(out[at].Message, want) || out[at].Status != check.Fail {
			t.Errorf("result %d: %+v", at, out[at])
		}
	}
	if out[listed].Target == out[listed+1].Target {
		t.Error("the two sums need their own names, so an accepted one does not hide the other")
	}
	if got := len(out[listed+1].Further); got != 900 {
		t.Errorf("the summed result names %d advisories, want 900", got)
	}
	if len(condense(nil, "", nil)) != 0 {
		t.Error("nothing found must stay nothing")
	}
}
