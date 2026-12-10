package vulndb

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var apkVersion = regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z]?)((?:_[a-z]+\d*)*)(?:-r(\d+))?$`)
var apkSuffix = regexp.MustCompile(`_([a-z]+)(\d*)`)

// Suffix order from apk: pre-releases sort before the plain version, patch
// levels after it.
var apkSuffixRank = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

// apkRelease is the leading dotted number of any version string.
var apkRelease = regexp.MustCompile(`^\d+(?:\.\d+)*`)

func apkReleaseCompare(a, b string) int {
	return slices.CompareFunc(strings.Split(a, "."), strings.Split(b, "."), func(p, q string) int {
		return cmp.Compare(apkNumber(p), apkNumber(q))
	})
}

// AlpineValid reports whether v has the apk version form AlpineCompare
// orders exactly (1.2.3a_p1-r4). For any other string the comparison is an
// approximation; see VersionUnderstood.
func AlpineValid(v string) bool { return apkVersion.MatchString(strings.TrimSpace(v)) }

// AlpineCompare orders apk versions such as 1.2.3a_p1-r4.
//
// A version outside that form is never compared as text from the first
// byte, which would put 10.0.0 before 9.0. Its leading dotted number is
// compared as numbers first. When those are equal the version that is not
// in apk form sorts first (it is treated as the older one, so an installed
// version that cannot be read is reported rather than assumed fixed), and
// two such versions compare as text. The order stays total, and callers
// learn about the approximation from VersionUnderstood and from the matcher
// label MatcherApproximate.
func AlpineCompare(a, b string) int {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	x, y := apkVersion.FindStringSubmatch(a), apkVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		if c := apkReleaseCompare(apkRelease.FindString(a), apkRelease.FindString(b)); c != 0 {
			return c
		}
		switch {
		case x != nil:
			return 1
		case y != nil:
			return -1
		}
		return strings.Compare(a, b)
	}
	if c := apkReleaseCompare(x[1], y[1]); c != 0 {
		return c
	}
	if c := strings.Compare(x[2], y[2]); c != 0 {
		return c
	}
	sx, sy := apkSuffix.FindAllStringSubmatch(x[3], -1), apkSuffix.FindAllStringSubmatch(y[3], -1)
	for i := 0; i < len(sx) || i < len(sy); i++ {
		rx, nx := apkSuffixAt(sx, i)
		ry, ny := apkSuffixAt(sy, i)
		if c := cmp.Compare(rx, ry); c != 0 {
			return c
		}
		if c := cmp.Compare(nx, ny); c != 0 {
			return c
		}
	}
	return cmp.Compare(apkNumber(x[4]), apkNumber(y[4]))
}

func apkSuffixAt(s [][]string, i int) (rank, number int) {
	if i >= len(s) {
		return 0, 0
	}
	return apkSuffixRank[s[i][1]], apkNumber(s[i][2])
}

func apkNumber(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
