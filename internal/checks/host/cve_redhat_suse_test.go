package host

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
	"github.com/openvapt/openvapt/internal/vulndb"
)

const (
	rpmShort = "rpm -qa --qf %{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"
	rpmLong  = "rpm -qa --qf %{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n"
)

// rpmHost is a host with an illustrative snapshot of three advisories.
func rpmHost(t *testing.T, osRelease, rpmQuery, packages string) *sys.Fake {
	t.Helper()
	row := func(eco, fixed string, names ...string) []vulndb.Affected {
		return []vulndb.Affected{{Ecosystem: eco, Package: names[0], Also: names[1:], Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}
	}
	s := vulndb.Snapshot{Header: vulndb.Header{Schema: 1, Generated: time.Now().UTC().Format("2006-01-02")}, Advisories: []vulndb.Advisory{
		{ID: "RHSA-T1", Aliases: []string{"CVE-2024-0001"}, Severity: "high", KEV: true, Exploited: []vulndb.Exploited{{CVE: "CVE-2024-0001", Added: "2024-02-01", Due: "2024-02-22", Ransomware: true}},
			Affected: row("Red Hat:enterprise_linux:9", "1:3.0.7-28.el9_4", "openssl", "openssl-libs")},
		{ID: "SUSE-SU-T1", Aliases: []string{"CVE-2024-0002"}, Severity: "high", Affected: row("SUSE:Linux Enterprise 15 SP6", "3.1.4-150600.5.7.1", "libopenssl3", "openssl-3")},
		// A later advisory with the same CVE and one more package.
		{ID: "SUSE-SU-T3", Aliases: []string{"CVE-2024-0002"}, Severity: "high", Affected: row("SUSE:Linux Enterprise 15 SP6", "3.1.4-150600.5.9.1", "openssl-3", "libopenssl-3-fips-provider")},
		{ID: "SUSE-SU-T2", Severity: vulndb.Unrated, Affected: row("SUSE:Linux Enterprise 15 SP6", "2.2.7-150000.3.59.1", "cups-client")},
	}}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return &sys.Fake{Files: map[string]string{"/etc/os-release": osRelease, collect.LabSnapshotPath: string(b)}, Commands: map[string]string{rpmQuery: packages}}
}

func runCVE(id string, f *sys.Fake) []check.Result {
	return check.Get(id).Run(context.Background(), f)
}

func TestCVERedHat(t *testing.T) {
	const rel = "ID=rhel\nVERSION_ID=9.4\n"
	old := rpmHost(t, rel, rpmLong, "openssl-libs\t1:3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm\t(none)\nopenssl\t1:3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm\t(none)\n")
	for _, id := range []string{"HOST-CVE-001", "HOST-CVE-002"} {
		rs := runCVE(id, old)
		if len(rs) != 1 || rs[0].Status != check.Fail || !strings.Contains(rs[0].Message, "fixed in 1:3.0.7-28.el9_4") {
			t.Fatalf("%s: one source package gives one finding: %+v", id, rs)
		}
		ev := strings.Join(rs[0].Evidence, "\n")
		if !strings.Contains(ev, "extended support subscription") {
			t.Errorf("%s: the limit must be stated: %s", id, ev)
		}
		if got := strings.Contains(ev, "added to the CISA Known Exploited Vulnerabilities catalogue on 2024-02-01; the due date 2024-02-22 applies to US federal agencies; known ransomware use: yes"); got != (id == "HOST-CVE-002") {
			t.Errorf("%s: catalogue evidence shown %v: %s", id, got, ev)
		}
	}
	fixed := rpmHost(t, rel, rpmLong, "openssl-libs\t1:3.0.7-28.el9_4\topenssl-3.0.7-28.el9_4.src.rpm\t(none)\n")
	if rs := runCVE("HOST-CVE-001", fixed); len(rs) != 1 || rs[0].Status != check.Pass || !strings.Contains(strings.Join(rs[0].Evidence, "\n"), "main Red Hat Enterprise Linux release") {
		t.Errorf("%+v", rs)
	}
}

func TestCVESUSE(t *testing.T) {
	f := rpmHost(t, "ID=sles\nVERSION_ID=15.6\n", rpmShort, "libopenssl3\t0:3.1.4-150600.5.1.1\nopenssl-3\t0:3.1.4-150600.5.1.1\ncups-client\t0:2.2.7-150000.3.50.1\n")
	rs := runCVE("HOST-CVE-001", f)
	if len(rs) != 2 || rs[0].Status != check.Fail || !strings.Contains(strings.Join(rs[0].Evidence, "\n"), "also installed: openssl-3 0:3.1.4-150600.5.1.1") {
		t.Errorf("each advisory gives one finding that names every package: %+v", rs)
	}
	rs = runCVE("HOST-CVE-004", f)
	if len(rs) != 1 || rs[0].Status != check.Fail || !strings.Contains(rs[0].Message, "1 Medium, Low or unrated advisories") {
		t.Errorf("an unrated advisory must stay visible: %+v", rs)
	}
}

// A release with no advisory data is never a Pass.
func TestCVEUncoveredReleaseIsIncomplete(t *testing.T) {
	for osRelease, want := range map[string]string{
		"ID=centos\nID_LIKE=\"rhel fedora\"\nVERSION_ID=9\n":           "CentOS",
		"ID=opensuse-tumbleweed\nVERSION_ID=20240823\n":                "Tumbleweed",
		"ID=ol\nVERSION_ID=9.6\n":                                      "does not cover this Linux distribution",
		"ID=rhel\nVERSION_ID=9.6\nVARIANT_ID=coreos\n":                 "could not be told",
		"ID=rhel\nVERSION_ID=7.9\n":                                    "no advisories for Red Hat:enterprise_linux:7",
		"ID=sles\nVERSION_ID=15.3\n":                                   "no advisories for SUSE:Linux Enterprise 15 SP3",
		"ID=sles\nVERSION_ID=16.0\nVARIANT_ID=\"something-unknown\"\n": "could not be told",
	} {
		f := rpmHost(t, osRelease, rpmShort, "bash\t0:4.4-1\n")
		f.Commands[rpmLong] = "bash\t0:4.4-1\tbash-4.4-1.src.rpm\t(none)\n"
		for _, id := range []string{"HOST-CVE-001", "HOST-CVE-002", "HOST-CVE-004"} {
			if rs := runCVE(id, f); len(rs) != 1 || rs[0].Status != check.Incomplete || !strings.Contains(rs[0].Message, want) {
				t.Errorf("%s on %q: %+v", id, osRelease, rs)
			}
		}
	}
}
