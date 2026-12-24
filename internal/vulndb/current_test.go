package vulndb

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

// A package can change its leading version inside one module stream, so a
// known stream decides alone; the number is only a guess for an unknown one.
func TestStreamDecidesBeforeLeadingNumber(t *testing.T) {
	const eco = "Red Hat:enterprise_linux:8"
	adv := func(fixed string, streams ...string) Snapshot {
		return Snapshot{Advisories: []Advisory{{ID: "RHSA-1", Streams: streams, Affected: []Affected{{Ecosystem: eco, Package: "podman",
			Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: fixed}}}}}}}}}
	}
	const fix = "3:4.9.4-1.module+el8.10.0+1+a"
	for _, c := range []struct {
		name             string
		s                Snapshot
		installed, known string
		want             int
	}{
		{"same stream, new leading number", adv(fix, "container-tools:rhel8"), "0:3.3.1-9.module+el8.5.0+1+a", "container-tools:rhel8", 1},
		{"stream not known", adv(fix, "container-tools:rhel8"), "0:3.3.1-9.module+el8.5.0+1+a", "", 0},
		{"another stream", adv(fix, "container-tools:rhel8"), "0:3.3.1-9.module+el8.5.0+1+a", "container-tools:4.0", 0},
		{"two streams of one module in the erratum", adv(fix, "container-tools:rhel8", "container-tools:4.0"), "0:3.3.1-9.module+el8.5.0+1+a", "container-tools:rhel8", 0},
		{"no dot in the version", adv("2:1-82.module+el8.10.0+1+a"), "2:1-81.module+el8.10.0+1+a", "", 1},
	} {
		if got := len(c.s.MatchStream(eco, "podman", c.installed, c.known)); got != c.want {
			t.Errorf("%s: %d matches, want %d", c.name, got, c.want)
		}
	}
	if v, _ := FixedVersion(adv(fix, "container-tools:rhel8").Advisories[0], eco, "podman", "0:3.3.1-9.module+el8.5.0+1+a", "container-tools:rhel8"); v != fix {
		t.Errorf("fixed version %q", v)
	}
}

func TestReleaseEnded(t *testing.T) {
	h := Header{Generated: "2026-12-23", Releases: map[string]Release{
		"Debian:12": {Newest: "2026-12-20"},
		"Debian:11": {Newest: "2026-08-31", NoticesOnly: true},
		"Debian:10": {Newest: "2026-12-01", NoticesOnly: true},
		"Alpine:v3": {Newest: ""},
	}}
	for eco, want := range map[string]string{"Debian:12": "", "npm": "", "Debian:11": "stopped on 2026-08-31", "Debian:10": "only the security notices", "Alpine:v3": "does not say"} {
		if got := h.ReleaseEnded(eco); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q", eco, got)
		}
	}
}

// No single damaged byte may load as a smaller or empty snapshot.
func TestDamagedSnapshotNeverLoads(t *testing.T) {
	s := Snapshot{Header: Header{Schema: 1, Generated: "2026-12-23", Counts: Counts{Advisories: 2}}, Advisories: []Advisory{
		{ID: "A1", Affected: []Affected{{Ecosystem: "npm", Package: "a"}}}, {ID: "A2", Affected: []Affected{{Ecosystem: "npm", Package: "b"}}}}}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if e := Encode(z, s); e != nil {
		t.Fatal(e)
	}
	_ = z.Close()
	for i := 10; i < b.Len(); i++ { // the first ten bytes are the gzip header
		for bit := range 8 {
			bad := bytes.Clone(b.Bytes())
			bad[i] ^= 1 << bit
			if got, e := Decode(bytes.NewReader(bad)); e == nil && len(got.Advisories) != 2 {
				t.Fatalf("byte %d bit %d loaded %d advisories without an error", i, bit, len(got.Advisories))
			}
		}
	}
	s.Header.Counts.Advisories = 3
	b.Reset()
	if e := Encode(&b, s); e != nil {
		t.Fatal(e)
	}
	if _, e := DecodeJSON(&b); e == nil {
		t.Error("a snapshot with fewer advisories than its header says must not load")
	}
}
