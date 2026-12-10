package sys

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// callerSources returns the text of every non-test Go file under
// internal/checks, the only place a scan runs commands from.
func callerSources(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(filepath.Join("..", "checks"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, err := os.ReadFile(p) // #nosec G304 -- test reads the repository's own sources
		if err != nil {
			return err
		}
		out[p] = string(b)
		return nil
	})
	if err != nil || len(out) == 0 {
		t.Fatalf("cannot read internal/checks: %v (%d files)", err, len(out))
	}
	return out
}

// hasCaller reports whether one source file names the command and every
// argument of argv as string literals (apt-get passes sys.AptSimulate).
func hasCaller(src string, argv []string) bool {
	if !strings.Contains(src, strconv.Quote(argv[0])) {
		return false
	}
	if slices.Equal(argv[1:], AptSimulate) {
		return strings.Contains(src, "sys.AptSimulate")
	}
	for _, a := range argv[1:] {
		if !strings.Contains(src, strconv.Quote(a)) {
			return false
		}
	}
	return true
}

// Least privilege: an allow-listed command line that no check runs is a
// permission nobody needs. Every entry must have a caller in internal/checks,
// so a dead entry cannot stay or come back.
func TestEveryAllowedCommandHasCaller(t *testing.T) {
	srcs := callerSources(t)
	called := func(argv []string) bool {
		for _, src := range srcs {
			if hasCaller(src, argv) {
				return true
			}
		}
		return false
	}
	for _, argv := range allowed {
		if !called(argv) {
			t.Errorf("allow-listed command %q has no caller in internal/checks; remove it", argv)
		}
	}
	// A shorter form of a longer entry ("ufw status" beside "ufw status
	// verbose") would borrow the longer entry's caller, so it is refused.
	for _, a := range allowed {
		for _, b := range allowed {
			if len(a) < len(b) && slices.Equal(a, b[:len(a)]) {
				t.Errorf("allow-listed command %q is a shorter form of %q; keep only the form a check runs", a, b)
			}
		}
	}
	// The test must be able to fail: the two removed forms have no caller.
	for _, dead := range [][]string{{"ufw", "status", "numbered", "extra"}, {"firewall-cmd", "--get-active-zones"}} {
		if called(dead) {
			t.Errorf("%q is reported as called; the caller search is too loose", dead)
		}
	}
}
