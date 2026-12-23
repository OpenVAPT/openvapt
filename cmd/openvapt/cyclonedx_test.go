package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/report"
)

// The list of installed software is written only when it is asked for, and
// never from a report that does not hold it.
func TestCycloneDXOnlyWhenAsked(t *testing.T) {
	f := scanFlags{formats: "html,json,sarif,md,csv,junit"}
	if err := f.prepare(); err != nil || f.engineOptions().Inventory {
		t.Errorf("collected without being asked for: %v", err)
	}
	f = scanFlags{formats: "json, CycloneDX"}
	if err := f.prepare(); err != nil || !f.engineOptions().Inventory || !slices.Contains(f.formatList, "cyclonedx") {
		t.Errorf("asked for: %v %v", err, f.formatList)
	}
	if d := scanFlagSet(&scanFlags{}).Lookup("format"); strings.Contains(d.DefValue, "cyclonedx") || !strings.Contains(d.Usage, "cyclonedx") {
		t.Errorf("--format: default %q, usage %q", d.DefValue, d.Usage)
	}

	r := &report.Report{Schema: report.SchemaVersion, Inventory: &report.Inventory{OS: "debian"}}
	b, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var ee *exitError
	if err := cmdExport([]string{p, "--format", "cyclonedx"}); !errors.As(err, &ee) || ee.code != 2 || !strings.Contains(err.Error(), "scan --format cyclonedx") {
		t.Errorf("export: %v", err)
	}
	if err := cmdDemo(t.Context(), []string{"practice", "--seed", "a", "--format", "cyclonedx"}); !errors.As(err, &ee) || ee.code != 2 {
		t.Errorf("practice lab: %v", err)
	}
}
