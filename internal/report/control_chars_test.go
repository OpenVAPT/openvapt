package report

import (
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
)

// A name on the scanned machine must not reach a terminal as an escape sequence.
func TestNoControlCharactersInPrintedFormats(t *testing.T) {
	r := &Report{Findings: []Finding{{ID: "X-1", Title: "T", Status: string(check.Fail), Severity: "high",
		Results: []check.Result{check.FailR("a\x1b[2Jb", "m\u009b31m", "e\u202egnp")}}}}
	for _, format := range []string{"html", "csv"} {
		_, b, err := r.Render(format)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(string(b), "\x1b\u009b\u202e") || !strings.Contains(string(b), "a[2Jb") {
			t.Errorf("%s holds a control character or lost the name", format)
		}
	}
}
