package main

import (
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/engine"
)

func TestProfiles(t *testing.T) {
	for _, p := range profiles {
		if bad := engine.Unmatched(p.Only); len(bad) > 0 {
			t.Errorf("profile %s names no known check: %v", p.Name, bad)
		}
		f := scanFlags{formats: "json", failOn: "high", profile: p.Name}
		if err := f.prepare(); err != nil {
			t.Errorf("profile %s: %v", p.Name, err)
		}
		if n := len(engine.Select(f.engineOptions())); n == 0 || n == len(engine.Select(engine.Options{})) {
			t.Errorf("profile %s selects %d checks", p.Name, n)
		}
	}
	f := scanFlags{formats: "json", failOn: "high", profile: "nope"}
	if m := usageCode(t, f.prepare()); !strings.Contains(m, "containers") {
		t.Error(m)
	}
	f = scanFlags{formats: "json", failOn: "high", profile: "web", only: "HOST-"}
	usageCode(t, f.prepare())
	usageCode(t, cmdControls([]string{"x", "--framework", "iso"}))
	usageCode(t, cmdHistory([]string{}))
}
