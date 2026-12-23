package vulndb

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func linesFixture(t *testing.T) []byte {
	t.Helper()
	row := func(eco string, names ...string) Affected {
		return Affected{Ecosystem: eco, Package: names[0], Also: names[1:], Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "2"}}}}}
	}
	kernels := []string{"linux", "linux-aws", "linux-gcp"}
	s := Snapshot{Header: Header{Schema: 1, Generated: "2026-12-23", Counts: Counts{Advisories: 5}}, Advisories: []Advisory{
		{ID: "A1", Severity: "high", Affected: []Affected{row("Ubuntu:22.04:LTS", kernels...), row("Ubuntu:24.04:LTS", "linux")}},
		{ID: "A2", Severity: "high", Affected: []Affected{row("Ubuntu:22.04:LTS", kernels...)}},
		{ID: "A3", Severity: "high", Affected: []Affected{row("Debian:12", "linux")}},
		{ID: "A4", Severity: "high", Affected: []Affected{row("npm", "left-pad")}},
		{ID: "A5", Severity: "high", Affected: []Affected{row("Ubuntu:22.04:LTS", "openssl"), row("Ubuntu:22.04:LTS", "nodejs", "linux-aws")}},
	}}
	var b bytes.Buffer
	if err := Encode(&b, s); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func ids(ms []Match) string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Advisory.ID)
	}
	return strings.Join(out, " ")
}

func TestEncodeDecodeLines(t *testing.T) {
	js := linesFixture(t)
	all, err := DecodeJSON(bytes.NewReader(js))
	if err != nil || len(all.Advisories) != 5 {
		t.Fatalf("%d advisories, %v", len(all.Advisories), err)
	}
	if got := ids(all.Match("Ubuntu:22.04:LTS", "linux-aws", "1")); got != "A1 A2 A5" {
		t.Errorf("a package named in several lists: %q", got)
	}
	// The same bytes on one line take the other path and must mean the same.
	one, err := DecodeJSON(strings.NewReader(strings.ReplaceAll(string(js), "\n", "")))
	if err != nil || ids(one.Match("Ubuntu:22.04:LTS", "linux-aws", "1")) != "A1 A2 A5" || one.Header.Generated != all.Header.Generated {
		t.Errorf("the two forms differ: %v", err)
	}

	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write(js)
	w.Close()
	want := func(eco string) bool { return !distribution(eco) || eco == "Ubuntu:24.04:LTS" }
	some, err := decodeGzip(bytes.NewReader(z.Bytes()), want)
	if err != nil {
		t.Fatal(err)
	}
	if len(some.Advisories) != 2 || some.Size() != 5 || !some.Covers("npm") || !some.Covers("Ubuntu:24.04:LTS") {
		t.Errorf("kept %d of %d", len(some.Advisories), some.Size())
	}
	if some.Covers("Ubuntu:22.04:LTS") || some.Covers("Debian:12") {
		t.Error("a release left out must not look covered, or its hosts would pass")
	}

	bad := bytes.Clone(z.Bytes())
	bad[len(bad)-6] ^= 1 // inside the gzip checksum
	if _, err := decodeGzip(bytes.NewReader(bad), want); err == nil {
		t.Error("a wrong checksum must be an error")
	}
}

func TestCutLinesAreAnError(t *testing.T) {
	js := linesFixture(t)
	for n := bytes.Index(js, []byte("A1")); n < len(js)-1; n += 7 {
		if _, err := DecodeJSON(bytes.NewReader(js[:n])); err == nil {
			t.Fatalf("cut at byte %d of %d loaded", n, len(js))
		}
	}
	if _, err := DecodeJSON(bytes.NewReader(append(bytes.Clone(js), "{}"...))); err == nil {
		t.Error("data after the end must be an error")
	}
}
