package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/vulndb"
)

func TestInRelease(t *testing.T) {
	const (
		el9    = "Red Hat:enterprise_linux:9"
		el10   = "Red Hat:enterprise_linux:10"
		sle156 = "SUSE:Linux Enterprise 15 SP6"
		sle125 = "SUSE:Linux Enterprise 12 SP5"
		sle16  = "SUSE:Linux Enterprise 16.0"
	)
	for _, c := range []struct {
		name, release string
		want          bool
	}{
		{"Red Hat:enterprise_linux:9::baseos", el9, true},
		{"Red Hat:enterprise_linux:9::appstream", el9, true},
		{"Red Hat:enterprise_linux:9::some_new_repository", el9, true},
		{"Red Hat:enterprise_linux:9::fastdatapath", el9, false},
		{"Red Hat:enterprise_linux:8::baseos", el9, false},
		{"Red Hat:enterprise_linux:10.2", el10, true},
		{"Red Hat:enterprise_linux:10::fastdatapath", el10, false},
		{"Red Hat:enterprise_linux:10.2", "Red Hat:enterprise_linux:1", false},
		{"Red Hat:enterprise_linux_eus:10.0", el10, false},
		{"Red Hat:rhel_eus:9.4::baseos", el9, false},
		{"Red Hat:rhel_aus:8.6::baseos", "Red Hat:enterprise_linux:8", false},
		{"Red Hat:openshift:4.16::el9", el9, false},
		{"SUSE:Linux Enterprise Module for Basesystem 15 SP6", sle156, true},
		{"SUSE:Linux Enterprise Module for Server Applications 15 SP6", sle156, true},
		{"SUSE:Linux Enterprise Module for Web and Scripting 15 SP6", sle156, true},
		{"SUSE:Linux Enterprise Module for Package Hub 15 SP6", sle156, true},
		{"SUSE:Package Hub 15 SP6", sle156, true},
		{"SUSE:Linux Enterprise Server 15 SP6-LTSS", sle156, true},
		{"SUSE:Linux Enterprise Server for SAP Applications 15 SP6", sle156, true},
		{"SUSE:Linux Enterprise Module for Basesystem 15 SP7", sle156, false},
		{"SUSE:Linux Enterprise Server 15 SP4-TERADATA", "SUSE:Linux Enterprise 15 SP4", false},
		{"SUSE:Linux Enterprise Installer Updates 15 SP6", sle156, false},
		{"SUSE:Linux Enterprise Module for Confidential Computing Technical Preview 15 SP6", sle156, false},
		{"SUSE:Linux Enterprise Module for Basesystem 15", sle156, false},
		{"SUSE:Linux Enterprise Module for Web and Scripting 12", sle125, true},
		{"SUSE:Linux Enterprise Server LTSS Extended Security 12 SP5", sle125, true},
		{"SUSE:Linux Enterprise Server 12", sle125, false},
		{"SUSE:Linux Enterprise Server 12 SP2-BCL", "SUSE:Linux Enterprise 12 SP2", false},
		{"SUSE:Enterprise Storage 7.1", sle156, false},
		{"SUSE:Linux Enterprise Server for SAP applications 16.0", sle16, true},
		{"SUSE:Linux Enterprise Server 16.1", sle16, false},
		{"SUSE:Linux Enterprise Server for NVIDIA 16.1", "SUSE:Linux Enterprise 16.1", false},
		{"SUSE:Linux Enterprise Micro 5.5", "SUSE:Linux Enterprise Micro 5.5", true},
		{"Ubuntu:Pro:22.04:LTS", "Ubuntu:22.04:LTS", true},
		{"Ubuntu:Pro:20.04:LTS", "Ubuntu:22.04:LTS", false},
		{"Ubuntu:Pro:FIPS-updates:22.04:LTS", "Ubuntu:22.04:LTS", false},
		{"Ubuntu:Pro:Realtime:22.04:LTS", "Ubuntu:22.04:LTS", false},
		{"SUSE:Linux Micro Extras 6.2", "SUSE:Linux Micro 6.2", true},
		{"openSUSE:Leap 15.6 NonFree", "openSUSE:Leap 15.6", true},
		{"openSUSE:Leap Micro 5.5", "openSUSE:Leap 15.5", false},
		{"openSUSE:Tumbleweed", "openSUSE:Leap 16.0", false},
	} {
		if got := inRelease(c.name, c.release); got != c.want {
			t.Errorf("inRelease(%q, %q) = %v", c.name, c.release, got)
		}
	}
}

// exports serves the KEV feed and one export per parent ecosystem.
func exports(t *testing.T, kev string, records map[string][]string) func(string) (string, error) {
	t.Helper()
	return func(u string) (string, error) {
		if strings.Contains(u, "cisa.gov") {
			return file(t, []byte(kev)), nil
		}
		for parent, rs := range records {
			if u != "https://osv-vulnerabilities.storage.googleapis.com/"+strings.ReplaceAll(parent, " ", "%20")+"/all.zip" {
				continue
			}
			var b bytes.Buffer
			z := zip.NewWriter(&b)
			for i, r := range rs {
				f, _ := z.Create(fmt.Sprintf("r%d.json", i))
				_, _ = f.Write([]byte(r))
			}
			z.Close()
			return file(t, b.Bytes()), nil
		}
		return "", fmt.Errorf("%s: HTTP 404", u)
	}
}

func TestRedHatAndSUSERecords(t *testing.T) {
	row := func(name, eco, fixed, more string) string {
		return `{"package":{"name":"` + name + `","ecosystem":"` + eco + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]` + more + `}`
	}
	redHat := `{"id":"RHSA-1","modified":"` + today + `","upstream":["CVE-2024-0001"],"summary":"Red Hat Security Advisory: nodejs:20 security update",
		"references":[{"url":"https://access.redhat.com/security/updates/classification/#important"}],"affected":[` + strings.Join([]string{
		row("nodejs", "Red Hat:enterprise_linux:9::appstream", "1:20.2-1.module+el9.4.0+1+a", ""),
		row("npm", "Red Hat:enterprise_linux:9::appstream", "1:20.2-1.module+el9.4.0+1+a", ""),
		row("npm", "Red Hat:enterprise_linux:9::crb", "1:20.2-1.module+el9.4.0+1+a", ""),
		row("nodejs-debuginfo", "Red Hat:enterprise_linux:9::appstream", "1:20.2-1.module+el9.4.0+1+a", ""),
		row("nodejs-nodemon", "Red Hat:enterprise_linux:9::appstream", "0:3.0-1.module+el9.4.0+1+a", ""),
		row("nodejs", "Red Hat:rhel_eus:9.2::appstream", "1:20.1-9.module+el9.2.0+1+a", ""),
	}, ",") + `]}`
	binaries := `,"ecosystem_specific":{"binaries":[{"cups-client":"2.2-1.5","cups-libs":"2.2-1.5","cups-extra":"9-1"}]}`
	suse := func(id, cve string) string {
		return `{"id":"` + id + `","modified":"` + today + `","upstream":[` + cve + `],"affected":[` + row("cups", "SUSE:Linux Enterprise Module for Basesystem 15 SP6", "2.2-1.5", binaries) + `]}`
	}
	s, err := build([]string{"Red Hat:enterprise_linux:9", "SUSE:Linux Enterprise 15 SP6"}, nil, exports(t,
		`{"vulnerabilities":[{"cveID":"CVE-2024-0001","dateAdded":"2024-02-01","dueDate":"2024-02-22","knownRansomwareCampaignUse":"Known"},{"cveID":"CVE-2024-0002","dateAdded":"bad\nline"}]}`,
		map[string][]string{"Red Hat": {redHat}, "SUSE": {suse("SUSE-SU-1", `"CVE-2024-0001"`), suse("SUSE-SU-2", `"CVE-2024-0002"`), suse("SUSE-SU-3", "")}}))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]vulndb.Advisory{}
	for _, a := range s.Advisories {
		by[a.ID] = a
	}
	rh := by["RHSA-1"]
	if rh.Severity != "high" || !slices.Equal(rh.Streams, []string{"nodejs:20"}) || len(rh.Affected) != 2 {
		t.Fatalf("%+v", rh)
	}
	if a := rh.Affected[0]; a.Ecosystem != "Red Hat:enterprise_linux:9" || a.Package != "nodejs" || !slices.Equal(a.Also, []string{"npm"}) {
		t.Errorf("repositories must fold into one row without debug packages: %+v", a)
	}
	if want := (vulndb.Exploited{CVE: "CVE-2024-0001", Added: "2024-02-01", Due: "2024-02-22", Ransomware: true}); !rh.KEV || len(rh.Exploited) != 1 || rh.Exploited[0] != want {
		t.Errorf("%+v", rh.Exploited)
	}
	if sev := by["SUSE-SU-1"].Severity; sev != "high" {
		t.Errorf("the rating another publisher gives the CVE must be used, got %q", sev)
	}
	if a := by["SUSE-SU-2"]; a.Severity != vulndb.Unrated || !a.KEV || a.Exploited[0].Added != "" {
		t.Errorf("an unrated SUSE advisory stays, and a malformed date is dropped: %+v", a)
	}
	if a := by["SUSE-SU-3"]; a.Severity != vulndb.Unrated || a.KEV {
		t.Errorf("%+v", a)
	}
	if len(s.Match("SUSE:Linux Enterprise 15 SP6", "cups-client", "0:2.2-1.4")) != 3 || len(s.Match("SUSE:Linux Enterprise 15 SP6", "cups-client", "0:2.2-1.5")) != 0 {
		t.Error("binary packages must match at their own fixed version")
	}
	if len(s.Match("SUSE:Linux Enterprise 15 SP6", "cups-extra", "0:2.2-1.5")) != 3 {
		t.Error("a binary with its own version uses that version")
	}
	if n := len(s.Header.Sources); n != 4 {
		t.Errorf("Red Hat and SUSE must be credited in the header, got %d sources", n)
	}
	var out bytes.Buffer
	if err := json.NewEncoder(&out).Encode(s); err != nil {
		t.Fatal(err)
	}
	back, err := vulndb.DecodeJSON(&out)
	if err != nil || len(back.Match("Red Hat:enterprise_linux:9", "npm", "1:20.1-1.module+el9.4.0+1+a")) != 1 {
		t.Errorf("a further package of a row must be found through the index: %v", err)
	}
}

// Some Ubuntu records name their CVE only inside their own identifier.
func TestKEVMatchesUbuntuIdentifier(t *testing.T) {
	kev, err := parseKEV([]byte(`{"vulnerabilities":[{"cveID":"CVE-2023-4911","knownRansomwareCampaignUse":"Unknown"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if x := exploited(osvRecord{ID: "UBUNTU-CVE-2023-4911"}, kev); len(x) != 1 || x[0].Ransomware {
		t.Errorf("%+v", x)
	}
	if x := exploited(osvRecord{ID: "UBUNTU-CVE-2023-49110"}, kev); x != nil {
		t.Errorf("%+v", x)
	}
}

// Ubuntu files most flaws of a package under Ubuntu Pro only.
func TestKeepsUbuntuProRows(t *testing.T) {
	row := func(eco, fixed string) map[string]any {
		return map[string]any{"package": map[string]string{"name": "tomcat9", "ecosystem": eco}, "ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": fixed}}}}}
	}
	seen := map[string]*vulndb.Advisory{}
	var r osvRecord
	b, _ := json.Marshal(map[string]any{"id": "UBUNTU-CVE-2025-24813", "severity": []any{map[string]string{"type": "Ubuntu", "score": "high"}},
		"affected": []any{row("Ubuntu:Pro:FIPS:22.04:LTS", "1"), row("Ubuntu:Pro:22.04:LTS", "9.0.58-1ubuntu0.2+esm2"), row("Ubuntu:22.04:LTS", "9.0.58-1ubuntu0.2+esm2")}})
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if !add(r, "Ubuntu:22.04:LTS", nil, nil, seen) {
		t.Fatal("a flaw fixed in Ubuntu Pro was dropped")
	}
	got := seen["UBUNTU-CVE-2025-24813"].Affected
	if len(got) != 2 || !got[0].Pro || got[1].Pro || got[0].Ecosystem != "Ubuntu:22.04:LTS" {
		t.Fatalf("%+v", got)
	}
}

// A live patch notice names no package version, and its flaws have records of
// their own, so it must not become a finding for every kernel.
func TestLeavesOutLivePatchNotices(t *testing.T) {
	r := osvRecord{ID: "LSN-0073-1", Upstream: []string{"CVE-2020-12351"}}
	r.Affected = make([]osvAffected, 1)
	r.Affected[0].Package.Name, r.Affected[0].Package.Ecosystem = "linux-aws", "Ubuntu:Pro:20.04:LTS"
	r.Affected[0].Ranges = []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}}}}
	if add(r, "Ubuntu:20.04:LTS", nil, nil, map[string]*vulndb.Advisory{}) {
		t.Error("a live patch notice was kept")
	}
	r.ID = "UBUNTU-CVE-2020-12351"
	if !add(r, "Ubuntu:20.04:LTS", nil, nil, map[string]*vulndb.Advisory{}) {
		t.Error("the record of the flaw itself was dropped")
	}
}
