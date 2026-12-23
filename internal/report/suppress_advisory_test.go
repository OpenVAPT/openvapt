package report_test

import (
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/report"
)

func cveReport(results ...check.Result) *report.Report {
	r := &report.Report{Schema: report.SchemaVersion, Findings: []report.Finding{{ID: "HOST-CVE-001", Title: "T", Severity: "high", Status: string(check.Fail), Results: results}}}
	r.Summarise()
	return r
}

func TestSuppressOneAdvisory(t *testing.T) {
	one := check.FailR("openssl", "a").About("DEBIAN-CVE-2026-1", []string{"CVE-2026-1"})
	later := check.FailR("openssl", "b").About("DEBIAN-CVE-2026-2", nil)
	both := check.FailR("openssl", "c").About("DSA-1", []string{"CVE-2026-1", "CVE-2026-2"})
	ghsa := check.FailR("lodash", "d").About("GHSA-x", []string{"CVE-2026-3"})
	const e1 = `{"id":"HOST-CVE-001","advisory":"cve-2026-1","reason":"r1","expires":"2027-02-01"}`
	const e2 = `{"id":"HOST-CVE-001","advisory":"CVE-2026-2","reason":"r2","expires":"2027-01-01"}`
	for _, tc := range []struct {
		name, file, reason string
		res                check.Result
	}{
		{"the named CVE", e1, "r1", one},
		{"a later CVE of the same package", e1, "", later},
		{"one of two CVEs in an advisory", e1, "", both},
		{"both CVEs, first expiry wins", e1 + "," + e2, "r2", both},
		{"the advisory by its own id", `{"id":"HOST-CVE-001","advisory":"DSA-1","reason":"r","expires":"2027-01-01"}`, "r", both},
		{"a GHSA by its CVE", `{"id":"HOST-CVE-001","advisory":"CVE-2026-3","reason":"r","expires":"2027-01-01"}`, "r", ghsa},
		{"a CVE under its source's name is still one of two", `{"id":"HOST-CVE-001","advisory":"DEBIAN-CVE-2026-1","reason":"r","expires":"2027-01-01"}`, "",
			check.FailR("openssl", "c").About("DSA-1", []string{"DEBIAN-CVE-2026-1", "DEBIAN-CVE-2026-2"})},
		{"a second GHSA of an advisory with two CVEs", `{"id":"HOST-CVE-001","advisory":"GHSA-b","reason":"r","expires":"2027-01-01"}`, "",
			check.FailR("x", "c").About("GHSA-a", []string{"GHSA-b", "CVE-2026-1", "CVE-2026-2"})},
		{"another source's name for the same CVE", `{"id":"HOST-CVE-001","advisory":"UBUNTU-CVE-2026-1","reason":"r","expires":"2027-01-01"}`, "r", one},
		{"another package", `{"id":"HOST-CVE-001","target":"curl","advisory":"CVE-2026-1","reason":"r","expires":"2027-01-01"}`, "", one},
		{"no advisory covers all", `{"id":"HOST-CVE-001","target":"open*","reason":"r","expires":"2027-01-01"}`, "r", later},
		{"a result without an advisory", e1, "", check.FailR("openssl", "x")},
	} {
		s, err := parse(t, "["+tc.file+"]")
		if err != nil {
			t.Fatal(err)
		}
		r := cveReport(tc.res)
		r.ApplySuppressions(s)
		got := ""
		if x := r.Findings[0].SuppressionFor(tc.res); x != nil {
			got = x.Reason
		}
		if got != tc.reason {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.reason)
		}
	}
	// Two advisories for one package: accepting one leaves the other open.
	s, _ := parse(t, "["+e1+"]")
	r := cveReport(one, later)
	r.ApplySuppressions(s)
	if f := r.Findings[0]; f.FullySuppressed() || f.SuppressionFor(later) != nil || f.SuppressionFor(one) == nil {
		t.Errorf("one accepted advisory hid another: %+v", f.Suppressed)
	}
	if !strings.Contains(r.Markdown(), "openssl (DEBIAN-CVE-2026-1)") {
		t.Error("the accepted advisory is not named")
	}
	if _, err := parse(t, `[{"id":"HOST-SSH-005","advisory":"CVE-2026-1","reason":"r","expires":"2027-01-01"}]`); err == nil {
		t.Error("an advisory on a check that reports none was accepted")
	}
}

func TestAdvisoriesInDiffAndSARIF(t *testing.T) {
	one := check.FailR("openssl", "a").About("DEBIAN-CVE-2026-1", nil)
	two := check.FailR("openssl", "b").About("DEBIAN-CVE-2026-2", nil)
	c := report.Compare(cveReport(one), cveReport(two))
	if len(c.Open) != 1 || !strings.Contains(c.Open[0].Note, "new advisory: DEBIAN-CVE-2026-2") || !strings.Contains(c.Open[0].Note, "advisory gone: DEBIAN-CVE-2026-1") {
		t.Errorf("diff: %+v", c.Open)
	}
	if c = report.Compare(cveReport(check.FailR("openssl", "a")), cveReport(two)); c.Open[0].Note != "" {
		t.Errorf("a report without advisory names cannot say what is new: %+v", c.Open)
	}
	// An advisory that only moved into a summed result is not gone.
	rest := check.FailR("openssl (further advisories)", "c")
	rest.Further = []string{"DEBIAN-CVE-2026-1"}
	if c = report.Compare(cveReport(one, rest), cveReport(two, rest)); strings.Contains(c.Open[0].Note, "gone") || !strings.Contains(c.Open[0].Note, "new advisory: DEBIAN-CVE-2026-2") {
		t.Errorf("diff with a summed result: %+v", c.Open)
	}
	b, err := cveReport(one, two).SARIF()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "openvaptTarget/v1") {
			seen[strings.TrimSpace(l)] = true
		}
	}
	if len(seen) != 2 {
		t.Errorf("two advisories share a fingerprint: %v", seen)
	}
}
