package host

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
	"github.com/openvapt/openvapt/internal/vulndb"
)

// debianHost is a Debian 12 machine with one held package, and a snapshot in
// which a CVE record calls the flaw unfixed while a notice names the fix.
func debianHost(t *testing.T, rel vulndb.Release) *sys.Fake {
	t.Helper()
	row := func(events ...vulndb.Event) []vulndb.Affected {
		return []vulndb.Affected{{Ecosystem: "Debian:12", Package: "lxd", Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: events}}}}
	}
	db := vulndb.Snapshot{Header: vulndb.Header{Schema: 1, Generated: "2026-12-23", Releases: map[string]vulndb.Release{"Debian:12": rel}}, Advisories: []vulndb.Advisory{
		{ID: "DEBIAN-CVE-2025-64507", Severity: "high", Affected: row(vulndb.Event{Introduced: "0"})},
		{ID: "DSA-6057-1", Aliases: []string{"CVE-2025-64507"}, Severity: "high", Affected: row(vulndb.Event{Introduced: "0"}, vulndb.Event{Fixed: "5.0.2-5+deb12u2"})},
	}}
	b, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	const release = "ID=debian\nVERSION_ID=\"12\"\n"
	return &sys.Fake{Files: map[string]string{
		collect.LabSnapshotPath: string(b),
		"/etc/os-release":       release,
		"/var/lib/dpkg/status":  "Package: lxd\nStatus: hold ok installed\nVersion: 5.0.2-5+deb12u1\n",
	}}
}

func TestCVEHeldPackageIsReportedWithItsFix(t *testing.T) {
	rs := check.Get("HOST-CVE-001").Run(context.Background(), debianHost(t, vulndb.Release{Newest: "2026-12-22"}))
	if len(rs) != 1 || rs[0].Status != check.Fail || !strings.Contains(rs[0].Message, "DSA-6057-1") || !strings.Contains(rs[0].Message, "fixed in 5.0.2-5+deb12u2") {
		t.Errorf("got %+v", rs)
	}
}

func TestDataEndedAfterSupport(t *testing.T) {
	for eco, want := range map[string]bool{"Alpine:v3.20": true, "Alpine:v3.25": false, "Alpine:v9.9": false, "Ubuntu:20.04:LTS": true, "Ubuntu:22.04:LTS": false, "Ubuntu:26.04:LTS": false, "Debian:11": false, "npm": false} {
		if got := dataEnded(vulndb.Header{Schema: 1, Generated: "2026-12-23"}, eco); (got != "") != want {
			t.Errorf("%s: %q", eco, got)
		}
	}
}

// A release whose advisories have ended never gives a clean result.
func TestCVEEndedReleaseIsIncomplete(t *testing.T) {
	for _, id := range []string{"HOST-CVE-001", "HOST-CVE-002", "HOST-CVE-004"} {
		for _, installed := range []bool{true, false} {
			f := debianHost(t, vulndb.Release{Newest: "2026-08-31", NoticesOnly: true})
			if !installed {
				f.Files["/var/lib/dpkg/status"] = "Package: vim\nStatus: install ok installed\nVersion: 1\n"
			}
			var said, passed bool
			for _, r := range check.Get(id).Run(context.Background(), f) {
				said = said || r.Status == check.Incomplete && strings.Contains(r.Message, "stopped on 2026-08-31")
				passed = passed || r.Status == check.Pass
			}
			if !said || passed {
				t.Errorf("%s: said %v, passed %v", id, said, passed)
			}
		}
	}
}
