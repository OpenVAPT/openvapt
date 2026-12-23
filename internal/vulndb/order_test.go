package vulndb

import (
	"math/rand"
	"testing"
)

// m2: a version outside the apk form is ordered by its leading numbers,
// never as text from the first byte.
func TestAlpineCompareUnparsedVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"10.0.0~abc", "9.0", 1},
		{"10.2.0_Git1-r0", "9.0-r0", 1},
		{"10.0.0-r0 ", "9.0.0-r0", 1},
		{"9.0", "10.0.0~abc", -1},
		{"2.0~x", "10.0-r1", -1},
		{"1.2.3~x", "1.2.3-r0", -1}, // same numbers: the unreadable one counts as older
		{"1.2.3-r0", "1.2.3~x", 1},
		{"1.2.3~a", "1.2.3~b", -1},
		{" 1.2.3-r1", "1.2.3-r1 ", 0},
	} {
		if got := AlpineCompare(c.a, c.b); got != c.want {
			t.Errorf("AlpineCompare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	for v, want := range map[string]bool{"1.2.3a_p1-r4": true, "10.0.0-r0 ": true, "10.0.0~abc": false, "10.2.0_Git1-r0": false, "": false} {
		if AlpineValid(v) != want || VersionUnderstood("Alpine:v3.20", v) != want {
			t.Errorf("AlpineValid(%q) != %v", v, want)
		}
	}
}

// m2: the approximation reaches the caller: the match is labelled, and
// VersionUnderstood tells a check to report Incomplete instead of Pass.
func TestApproximateMatchIsLabelled(t *testing.T) {
	aff := Affected{Ecosystem: "Alpine:v3.20", Package: "busybox", Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "9.0-r0"}}}}}
	if how, ok := affectedBy(aff, "10.2.0_Git1-r0", false); ok {
		t.Errorf("10.2.0_Git1-r0 is above the fix 9.0-r0 and must not match (%s)", how)
	}
	if how, ok := affectedBy(aff, "8.1~weird", false); !ok || how != MatcherApproximate {
		t.Errorf("unreadable version below the fix: got %q %v, want %q", how, ok, MatcherApproximate)
	}
	if how, ok := affectedBy(aff, "8.1-r2", false); !ok || how != MatcherRange {
		t.Errorf("ordinary version: got %q %v", how, ok)
	}
	if VersionUnderstood("Alpine:v3.20", "10.2.0_Git1-r0") || !VersionUnderstood("Debian:12", "anything") || VersionUnderstood("PyPI", "not a version") || !VersionUnderstood("PyPI", "1.0rc1") {
		t.Error("VersionUnderstood gave a wrong answer")
	}
}

// m3: local version labels do not change pre, post or dev status, and
// preview spells rc.
func TestPEP440DedicatedGroups(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0+dev", "1.0", 0},
		{"1.0+postgres", "1.0", 0},
		{"1.0+rev2", "1.0", 0},
		{"1.0preview1", "1.0rc1", 0},
		{"1.0pre1", "1.0c1", 0},
		{"1.0preview1", "1.0", -1},
		{"1.0preview2", "1.0rc1", 1},
		{"1.0.dev1", "1.0a1", -1},
		{"1.0.dev1+post", "1.0.dev1", 0},
		{"1.0.post1", "1.0", 1},
		{"1.0-1", "1.0.post1", 0},
		{"1.0.post1.dev2", "1.0.post1", -1},
		{"1.0rc1+dev", "1.0rc1", 0},
		{"1.0a1.dev1", "1.0a1", -1},
		{"1!0.5", "2.0", 1},
		{"10.0weird", "9.0", 1},
		{"1.0weird", "1.0", -1},
	} {
		if got := PEP440Compare(c.a, c.b); got != c.want {
			t.Errorf("PEP440Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := PEP440Compare(c.b, c.a); got != -c.want {
			t.Errorf("PEP440Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

var comparators = map[string]func(string, string) int{
	"Debian": DebianCompare, "RPM": RPMCompare, "Alpine": AlpineCompare, "Semver": SemverCompare,
	"Composer": ComposerCompare, "WordPress": WordPressCompare, "PEP440": PEP440Compare, "Gem": GemCompare,
}

// versionPieces builds version strings in each ecosystem's own grammar,
// plus a share of malformed ones for the comparators that define an order
// for them.
var versionPieces = map[string][][]string{
	"Debian":    {{"", "1:", "2:"}, {"1", "2", "10", "1.0", "1.2.3", "9.18.1", "2.0.0"}, {"", "~rc1", "~beta2", "+dfsg", "a", "p1", ".1"}, {"", "-1", "-2", "-1ubuntu2", "-10", "-1+deb12u1", "-1~bpo12+1"}},
	"RPM":       {{"", "1:", "2:"}, {"1", "2", "10", "1.0", "1.2.3", "3.0.7", "2.0.0"}, {"", "~rc1", "~beta2", "^git1", "a", ".1"}, {"", "-1", "-2", "-27.el9", "-10.el9_4", "-1.module+el8.9.0+1+ab12"}},
	"Alpine":    {{"1", "2", "10", "1.0", "1.2.3", "9.0", "10.0.0"}, {"", "a", "b"}, {"", "_alpha1", "_beta", "_rc2", "_p1", "_git20240101", "~abc", "_Git1", "+x"}, {"", "-r0", "-r1", "-r10", " "}},
	"Semver":    {{"", "v"}, {"1", "2", "10", "1.0", "1.2.3", "1.2.0", "10.0.0"}, {"", "-alpha", "-alpha.1", "-beta.2", "-rc.1", "-rc.10", "-1", "-2"}, {"", "+build5"}},
	"Composer":  {{"", "v"}, {"1", "2", "10", "1.0", "1.2.3", "1.2.0", "10.0.0"}, {"", "-dev", "-alpha1", "-beta2", "-beta10", "-RC1", "-p1", "-patch2", "-stable", "-r1", ".dev1", ".post1", "-post2", "_git", "rc", "-x.7", "+build"}},
	"WordPress": {{"", "v"}, {"1", "2", "10", "6.4", "6.4.0", "6.4.1", "6.5"}, {"", "-alpha1", "-beta1", "-beta2", "-RC1", "-rc2"}},
	"PEP440":    {{"", "v", "1!", "2!"}, {"1", "2", "10", "1.0", "1.2.3", "1.2.0", "10.0.0"}, {"", "a1", "b2", "rc1", "preview1", ".pre2", "c3", "weird"}, {"", ".post1", "-1", ".rev2"}, {"", ".dev1", ".dev3"}, {"", "+dev", "+postgres", "+local.1"}},
	"Gem":       {{"1", "2", "10", "1.0", "1.2.3", "1.2.0", "10.0.0"}, {"", ".pre", ".rc1", ".beta2", ".a", ".1"}},
}

func randomVersion(r *rand.Rand, eco string) string {
	s := ""
	for _, choices := range versionPieces[eco] {
		s += choices[r.Intn(len(choices))]
	}
	return s
}

// Review 2026-12-09: a flag Composer does not know sorts below dev and never
// ties with it, so the order stays transitive. The chain that broke it:
// 1.0-r1 <= 1.0.dev1 <= 1.0.post1 while 1.0-r1 > 1.0.post1.
func TestComposerCompareUnknownFlagsAreBelowDev(t *testing.T) {
	chain := []string{"1.0.post1", "1.0-post2", "1.0-r1", "1.0.dev1", "1.0-alpha1", "1.0-beta2", "1.0-RC1", "1.0", "1.0-patch1", "1.0.1-r1"}
	for i, a := range chain {
		for j, b := range chain {
			want := sign(i - j)
			if got := ComposerCompare(a, b); got != want {
				t.Errorf("ComposerCompare(%q, %q) = %d, want %d", a, b, got, want)
			}
		}
	}
}

// m3: every comparator is a consistent order: cmp(a,b) = -cmp(b,a),
// cmp(a,a) = 0, and a <= b <= c implies a <= c, with equality carried over.
func TestComparatorsAreAntisymmetricAndTransitive(t *testing.T) {
	for eco, cmp := range comparators {
		r := rand.New(rand.NewSource(20261209))
		vs := make([]string, 60)
		for i := range vs {
			vs[i] = randomVersion(r, eco)
		}
		bad := 0
		for _, a := range vs {
			if cmp(a, a) != 0 {
				t.Errorf("%s: cmp(%q, itself) != 0", eco, a)
			}
			for _, b := range vs {
				ab := cmp(a, b)
				if ab < -1 || ab > 1 {
					t.Errorf("%s: cmp(%q, %q) = %d is not -1, 0 or 1", eco, a, b, ab)
				}
				if ba := cmp(b, a); ab != -ba {
					t.Errorf("%s: not antisymmetric: cmp(%q, %q) = %d but reversed = %d", eco, a, b, ab, ba)
					bad++
				}
				for _, c := range vs {
					bc, ac := cmp(b, c), cmp(a, c)
					if ab <= 0 && bc <= 0 && (ac > 0 || (ac == 0 && (ab < 0 || bc < 0))) {
						t.Errorf("%s: not transitive: %q <= %q <= %q gives %d, %d but cmp(first, last) = %d", eco, a, b, c, ab, bc, ac)
						bad++
					}
					if bad > 5 {
						t.Fatalf("%s: stopping after several violations", eco)
					}
				}
			}
		}
	}
}

// m3: no comparator panics, and each stays antisymmetric, on any input.
func FuzzComparators(f *testing.F) {
	for _, s := range [][2]string{{"10.0.0~abc", "9.0"}, {"1.0+dev", "1.0"}, {"1.0preview1", "1.0rc1"}, {"", "-"}, {"1:", "~"}, {"^", "1.0^"}, {"v", "1!"}, {"1..2", ".."}, {"\x00", "9" + "9999999999999999999999"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for eco, cmp := range comparators {
			ab, ba := cmp(a, b), cmp(b, a)
			if ab != -ba || ab < -1 || ab > 1 {
				t.Fatalf("%s: cmp(%q, %q) = %d, reversed = %d", eco, a, b, ab, ba)
			}
			if cmp(a, a) != 0 {
				t.Fatalf("%s: cmp(%q, itself) != 0", eco, a)
			}
			VersionUnderstood("Alpine:v3.20", a)
			VersionUnderstood("PyPI", b)
		}
	})
}
