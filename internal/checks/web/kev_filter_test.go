package web

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/vulndb"
)

// A known exploited library stays reported even at a Medium rating; a plain
// Medium advisory does not.
func TestWebCVEKeepsMediumKEV(t *testing.T) {
	run := func(kev bool) string {
		f := lab.Vulnerable()
		var db vulndb.Snapshot
		if err := json.Unmarshal([]byte(f.Files[collect.LabSnapshotPath]), &db); err != nil {
			t.Fatal(err)
		}
		for i := range db.Advisories {
			if a := &db.Advisories[i]; slices.Contains(vulndb.CVEs(*a), "CVE-2023-30861") {
				a.Severity, a.KEV = "medium", kev
			}
		}
		changed, err := json.Marshal(db)
		if err != nil {
			t.Fatal(err)
		}
		f.Files[collect.LabSnapshotPath] = string(changed)
		var b strings.Builder
		for _, r := range check.Get("WEB-CVE-001").Run(context.Background(), f) {
			if r.Target == "Medium and Low advisories" {
				if kev || r.Status != check.Pass || !strings.Contains(strings.Join(r.Evidence, " "), "flask") {
					t.Errorf("a plain Medium advisory must be listed without failing: %+v", r)
				}
				continue
			}
			b.WriteString(r.Message + "\n")
		}
		return b.String()
	}
	if !strings.Contains(run(true), "CVE-2023-30861") {
		t.Error("a known exploited Medium advisory must be reported")
	}
	if strings.Contains(run(false), "CVE-2023-30861") {
		t.Error("a plain Medium advisory belongs out of WEB-CVE-001")
	}
}
