package web

import (
	"context"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/vulndb"
)

func TestWebCVEWordPressAndFixture(t *testing.T) {
	rs := check.Get("WEB-CVE-001").Run(context.Background(), lab.Vulnerable())
	wp := false
	for _, r := range rs {
		if r.Target == "wordpress" && r.Status == check.Fail && strings.Contains(r.Message, "5.2.1") {
			wp = true
		}
	}
	if !wp {
		t.Errorf("vulnerable WordPress core must fail WEB-CVE-001: %+v", rs)
	}
	f := lab.Hardened()
	delete(f.Files, collect.LabSnapshotPath)
	rs = check.Get("WEB-CVE-001").Run(context.Background(), f)
	// Only the fixture has nothing to match; a shipped snapshot finds real
	// advisories for the lab's lockfiles.
	if db, e := vulndb.EmbeddedFor(); e != nil {
		t.Fatal(e)
	} else if db.Header.Fixture && (len(rs) != 1 || rs[0].Status != check.Incomplete) {
		t.Errorf("fixture snapshot must give Incomplete, got %+v", rs)
	}
	// A snapshot without WordPress data cannot pass a WordPress inventory.
	f = lab.Hardened()
	f.Files[collect.LabSnapshotPath] = strings.ReplaceAll(f.Files[collect.LabSnapshotPath], "WordPress:Core", "Other:Core")
	rs = check.Get("WEB-CVE-001").Run(context.Background(), f)
	found := false
	for _, r := range rs {
		if r.Status == check.Incomplete && strings.Contains(r.Message, "No WordPress advisory data in snapshot") {
			found = true
		}
	}
	if !found {
		t.Errorf("want Incomplete for uncovered WordPress inventory, got %+v", rs)
	}
}

// A version the comparator cannot order exactly was compared by
// approximation: finding nothing for it is Incomplete, never a clean Pass.
func TestWebCVEUnparsedVersionIsIncomplete(t *testing.T) {
	f := lab.Hardened()
	if rs := check.Get("WEB-CVE-001").Run(context.Background(), f); len(rs) != 1 || rs[0].Status != check.Pass {
		t.Fatalf("hardened lab baseline: %+v", rs)
	}
	f = lab.Hardened()
	f.Files["/var/www/shop/api/requirements.txt"] = "Flask==3.0.3.weird_build\n"
	rs := check.Get("WEB-CVE-001").Run(context.Background(), f)
	found := false
	for _, r := range rs {
		if r.Status == check.Pass {
			t.Errorf("an unparsed version must not pass: %+v", r)
		}
		if r.Status == check.Incomplete && strings.Contains(r.Message, "does not recognise") && strings.Contains(strings.Join(r.Evidence, "\n"), "flask 3.0.3.weird_build (PyPI)") {
			found = true
		}
	}
	if !found {
		t.Errorf("want Incomplete naming the unparsed version, got %+v", rs)
	}
}
