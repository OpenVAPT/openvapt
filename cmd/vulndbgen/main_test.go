package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/vulndb"
)

// file writes b to a temporary file, as fetch would, and returns its path.
func file(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "dl")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// getter serves the KEV feed and one Debian export holding records.
func getter(t *testing.T, kev string, records ...map[string]any) func(string) (string, error) {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i, r := range records {
		f, err := z.Create(fmt.Sprintf("r%d.json", i))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(f).Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	z.Close()
	return func(u string) (string, error) {
		switch u {
		case "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json":
			return file(t, []byte(kev)), nil
		case "https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip":
			return file(t, b.Bytes()), nil
		}
		return "", fmt.Errorf("%s: HTTP 404", u)
	}
}

func rec(id string, sev []map[string]string, extra map[string]any) map[string]any {
	r := map[string]any{"id": id, "modified": today, "severity": sev, "affected": []map[string]any{{"package": map[string]string{"name": "sudo", "ecosystem": "Debian:12"}}}}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

const noKEV = `{"vulnerabilities":[]}`

// today dates the records of a feed that is still updated.
var today = time.Now().UTC().Format(time.RFC3339)

// Debian records are DEBIAN-CVE-* and name the CVE only in "upstream".
func TestKEVMatchesUpstream(t *testing.T) {
	get := getter(t, `{"vulnerabilities":[{"cveID":"CVE-2021-3156"}]}`,
		rec("DEBIAN-CVE-2021-3156", nil, map[string]any{"upstream": []string{"CVE-2021-3156"}}))
	s, err := build([]string{"Debian:12"}, map[string]bool{"sudo": true}, get)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Advisories) != 1 || !s.Advisories[0].KEV {
		t.Fatalf("upstream CVE in KEV must mark the record KEV: %+v", s.Advisories)
	}
}

func TestSeverityV4AndUbuntu(t *testing.T) {
	cases := []struct {
		id   string
		sev  []map[string]string
		want string
	}{
		{"V4-CRIT", []map[string]string{{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}, "critical"},
		{"V4-HIGH", []map[string]string{{"type": "CVSS_V4", "score": "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"}}, "high"},
		{"V4-LOW", []map[string]string{{"type": "CVSS_V4", "score": "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"}}, "medium"},
		{"V4-BROKEN", []map[string]string{{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}}, "high"},
		{"V3-WINS", []map[string]string{{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}, {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}, "high"},
		{"UB-CRIT", []map[string]string{{"type": "Ubuntu", "score": "critical"}}, "critical"},
		{"UB-HIGH", []map[string]string{{"type": "Ubuntu", "score": "High"}}, "high"},
		{"UB-MED", []map[string]string{{"type": "Ubuntu", "score": "medium"}}, "medium"},
		{"UB-LOW", []map[string]string{{"type": "Ubuntu", "score": "low"}}, "low"},
	}
	for _, c := range cases {
		var r osvRecord
		b, _ := json.Marshal(rec(c.id, c.sev, nil))
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		if got, _, _ := severity(r); got != c.want {
			t.Errorf("%s: got %q, want %q", c.id, got, c.want)
		}
	}
}

func TestOversizeEntryIsAnError(t *testing.T) {
	big := rec("BIG-1", nil, map[string]any{"summary": strings.Repeat("x", maxEntry)})
	if _, err := build([]string{"Debian:12"}, map[string]bool{"sudo": true}, getter(t, noKEV, big)); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected a record limit error, got %v", err)
	}
}

func TestParseFailureThreshold(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i := 0; i < 10; i++ {
		f, _ := z.Create(fmt.Sprintf("r%d.json", i))
		body := `{"id":"OK-` + strconv.Itoa(i) + `"}`
		if i == 0 {
			body = "{not json"
		}
		_, _ = f.Write([]byte(body))
	}
	z.Close()
	get := func(u string) (string, error) {
		if strings.Contains(u, "cisa.gov") {
			return file(t, []byte(noKEV)), nil
		}
		return file(t, b.Bytes()), nil
	}
	if _, err := build([]string{"Debian:12"}, nil, get); err == nil || !strings.Contains(err.Error(), "failed to parse") {
		t.Fatalf("1 in 10 failing must exceed the limit, got %v", err)
	}
}

func TestFetchRefusesUnsafe(t *testing.T) {
	if _, err := fetch("http://example.invalid/x"); err == nil {
		t.Error("plain http accepted")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			w.Header().Set("Content-Length", strconv.FormatInt(maxDownload+1, 10))
			w.WriteHeader(200)
		case "/redirect":
			http.Redirect(w, r, "http://127.0.0.1:1/plain", http.StatusFound)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	old := client
	defer func() { client = old }()
	c := srv.Client()
	c.CheckRedirect = old.CheckRedirect
	client = c
	if _, err := fetch(srv.URL + "/big"); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("oversized Content-Length accepted: %v", err)
	}
	if _, err := fetch(srv.URL + "/redirect"); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Errorf("redirect to http accepted: %v", err)
	}
	p, err := fetch(srv.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p)
	if b, _ := os.ReadFile(p); string(b) != "ok" {
		t.Errorf("got %q", b)
	}
}

func TestBuildLocalFeeds(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	f, e := z.Create("one.json")
	if e != nil {
		t.Fatal(e)
	}
	record := map[string]any{"id": "TEST-1", "modified": today, "aliases": []string{"CVE-2021-3156"}, "summary": "test", "severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, "affected": []map[string]any{{"package": map[string]string{"name": "sudo", "ecosystem": "Debian:12"}, "ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "2.0"}}}}}}}
	if e = json.NewEncoder(f).Encode(record); e != nil {
		t.Fatal(e)
	}
	z.Close()
	get := func(url string) (string, error) {
		if url == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" {
			return file(t, []byte("{\"vulnerabilities\":[{\"cveID\":\"CVE-2021-3156\"}]}")), nil
		}
		if url == "https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip" {
			return file(t, b.Bytes()), nil
		}
		return "", fmt.Errorf("unexpected URL %s", url)
	}
	s, e := build([]string{"Debian:12"}, map[string]bool{"sudo": true}, get)
	if e != nil {
		t.Fatal(e)
	}
	if s.Header.Fixture || s.Header.Counts.Advisories != 1 || !s.Advisories[0].KEV || s.Advisories[0].Severity != "critical" {
		t.Fatalf("unexpected snapshot: %+v", s)
	}
}

// The records of every release live in the export named after the ecosystem.
// The generator must ask for that one only, escape the space, download it once
// and keep only the requested releases' records.
func TestOneExportForAllReleases(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i, eco := range []string{"Rocky Linux:9", "Rocky Linux:8"} {
		f, _ := z.Create(fmt.Sprintf("r%d.json", i))
		rec := map[string]any{"id": fmt.Sprintf("RLSA-%d", i), "modified": today, "severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			"affected": []map[string]any{{"package": map[string]string{"name": "sudo", "ecosystem": eco}}}}
		_ = json.NewEncoder(f).Encode(rec)
	}
	z.Close()
	calls := map[string]int{}
	get := func(u string) (string, error) {
		calls[u]++
		switch u {
		case "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json":
			return file(t, []byte(`{"vulnerabilities":[]}`)), nil
		case "https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip":
			return file(t, b.Bytes()), nil
		}
		return "", fmt.Errorf("%s: HTTP 404", u)
	}
	s, e := build([]string{"Rocky Linux:9", "Rocky Linux:8"}, map[string]bool{"sudo": true}, get)
	if e != nil {
		t.Fatal(e)
	}
	if s.Header.Counts.Advisories != 2 || s.Header.Counts.Affected != 2 {
		t.Fatalf("each release must keep only its own record: %+v", s.Header.Counts)
	}
	if calls["https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip"] != 1 {
		t.Errorf("export downloaded %d times", calls["https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip"])
	}
	if len(calls) != 2 {
		t.Errorf("OSV stopped updating the exports of single releases, so they must not be read: %v", calls)
	}
}

func TestErratumSummarySeverity(t *testing.T) {
	for _, c := range []struct{ id, summary, want string }{
		{"ALSA-1", "Important: openssh security update", "high"},
		{"RLSA-1", "Critical: kernel update", "critical"},
		{"ALSA-2", "Moderate: curl update", "medium"},
		{"GHSA-1", "Critical: not a vendor rating", ""},
	} {
		if got, _, _ := rate(osvRecord{ID: c.id, Summary: c.summary}); got != c.want {
			t.Errorf("%s: got %q, want %q", c.id, got, c.want)
		}
	}
}

// A feed whose newest record is old has stopped, or carries no dates.
func TestStoppedFeedFails(t *testing.T) {
	high := []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
	for _, modified := range []string{"2024-10-04T15:53:23Z", ""} {
		_, err := build([]string{"Debian:12"}, nil, getter(t, noKEV, rec("OLD", high, map[string]any{"modified": modified})))
		if err == nil || !strings.Contains(err.Error(), "stopped") {
			t.Errorf("newest record %q: got %v", modified, err)
		}
	}
}

func TestWithdrawnDropped(t *testing.T) {
	s, err := build([]string{"Debian:12"}, nil, getter(t, `{"vulnerabilities":[]}`,
		rec("KEEP", []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, nil),
		rec("GONE", []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, map[string]any{"withdrawn": "2026-01-01T00:00:00Z"})))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Advisories) != 1 || s.Advisories[0].ID != "KEEP" {
		t.Fatalf("got %+v", s.Advisories)
	}
}

func TestEmptyEcosystemFails(t *testing.T) {
	_, err := build([]string{"Debian:12"}, nil, getter(t, `{"vulnerabilities":[]}`, rec("LOW", nil, nil)))
	if err == nil || !strings.Contains(err.Error(), "no advisories") {
		t.Fatalf("got %v", err)
	}
}

func TestNoteRelease(t *testing.T) {
	releases := map[string]vulndb.Release{}
	for _, r := range [][3]string{
		{"Debian:11", "DLA-1", "2026-08-31T10:00:00Z"}, {"Debian:11", "DLA-2", "2026-08-01T10:00:00Z"}, {"Debian:11", "DLA-3", "2999-01-01T00:00:00Z"},
		{"Debian:12", "DSA-1", "2026-12-01T10:00:00Z"}, {"Debian:12", "DEBIAN-CVE-2026-1", "2026-12-20T10:00:00Z"},
		{"Alpine:v3.22", "ALPINE-CVE-2026-1", "2026-12-20T10:00:00Z"}, {"npm", "GHSA-1", "2026-12-20T10:00:00Z"},
	} {
		noteRelease(releases, r[0], osvRecord{ID: r[1], Published: r[2]})
	}
	want := map[string]vulndb.Release{"Debian:11": {Newest: "2026-08-31", NoticesOnly: true}, "Debian:12": {Newest: "2026-12-20"}, "Alpine:v3.22": {Newest: "2026-12-20"}}
	if !maps.Equal(releases, want) {
		t.Errorf("got %+v, want %+v", releases, want)
	}
}
