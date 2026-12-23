package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
)

func historyReport(t *testing.T, dir, host, version string, day, failed int) {
	t.Helper()
	r := &Report{Schema: SchemaVersion, Tool: Tool{Version: version},
		Scan: Scan{Host: host, Checks: 3, Started: time.Date(2026, 12, day, 8, 0, 0, 0, time.UTC)}, Summary: Summary{Failed: failed, High: failed}}
	b, err := r.JSON()
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "report.json"), b, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestHistory(t *testing.T) {
	dir := t.TempDir()
	// Folder names are not in time order: the scan time decides.
	historyReport(t, filepath.Join(dir, "b"), "web1", "v1", 1, 5)
	historyReport(t, filepath.Join(dir, "a"), "web1", "v1", 2, 3)
	historyReport(t, filepath.Join(dir, "c"), "web1", "v2", 3, 9)
	historyReport(t, filepath.Join(dir, "d"), "=cmd()\x1b[31m", "v2", 4, 1)
	if err := os.MkdirAll(filepath.Join(dir, "broken"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken", "report.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := ReadHistory(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	h.Print(&b)
	out := b.String()
	for _, want := range []string{"-2 failed", "not comparable: another OpenVAPT version", "not comparable: another machine", "Not read: broken"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "+6 failed") || strings.Contains(out, "\x1b") {
		t.Errorf("a different version must not be compared, and control characters must not print:\n%s", out)
	}
	b.Reset()
	if err := h.WriteCSV(&b); err != nil || !strings.Contains(b.String(), "'=cmd()") || strings.Count(b.String(), "\n") != 5 {
		t.Errorf("csv: %v\n%s", err, b.String())
	}
	if _, err := ReadHistory(t.TempDir()); err == nil {
		t.Error("an empty folder must be an error, not an empty history")
	}
}

func TestControlCoverage(t *testing.T) {
	st := check.Standards{CIS: []string{"4.1", "none"}, NIST: []string{"AC-6", "AC-6"}, OWASP: []string{"A02:2025"}}
	r := &Report{Findings: []Finding{
		{ID: "A", Status: string(check.Fail), Standards: st},
		{ID: "B", Status: string(check.Pass), Standards: st},
		{ID: "C", Status: string(check.Skip), Standards: st},
	}}
	rows := r.ControlCoverage("nist")
	if len(rows) != 1 || rows[0].Checks != 3 || rows[0].Failed != 1 || rows[0].Passed != 1 || rows[0].Undecided() != 1 {
		t.Errorf("a control named twice by one check counts once: %+v", rows)
	}
	if n := len(r.ControlCoverage()); n != 3 {
		t.Errorf("all frameworks: %d rows", n)
	}
	var b bytes.Buffer
	r.PrintControls(&b, "cis")
	if !strings.Contains(b.String(), "does not mean that the control is met") {
		t.Error("the table must say what it is not")
	}
}

func TestHistoryNamesAnotherSelection(t *testing.T) {
	a := historyRow{Tool: "v1", Checks: "HOST-SSH-001", DB: "2026-12-01"}
	for _, tc := range []struct {
		b    historyRow
		want string
	}{
		{a, ""},
		{historyRow{Tool: "v1", Checks: "WEB-HDR-001", DB: "2026-12-01"}, "another set of checks"},
		{historyRow{Tool: "v1", Checks: "HOST-SSH-001", DB: "2026-12-20"}, "another vulnerability snapshot"},
	} {
		if got := tc.b.differs(a); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}
