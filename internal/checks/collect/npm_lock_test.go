package collect

import (
	"fmt"
	"strings"
	"testing"
)

func TestNpmLockFindsNestedPackages(t *testing.T) {
	for name, c := range map[string][2]string{
		"version 1": {`{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"lodash":{"version":"4.17.4"}}},"lodash":{"version":"4.17.21"}}}`,
			"a@1.0.0 lodash@4.17.21 lodash@4.17.4"},
		"version 3": {`{"lockfileVersion":3,"packages":{"":{"name":"site","version":"9.0.0"},"packages/shop":{"name":"shop","version":"1.0.0"},"node_modules/shop":{"link":true},
			"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/@x/b":{"version":"2.0.0"},"packages/shop/node_modules/lodash":{"version":"4.17.4"},"node_modules/old":{"name":"lodash","version":"3.0.0"}}}`,
			"@x/b@2.0.0 a@1.0.0 lodash@3.0.0 lodash@4.17.4"},
		"version 2 repeats itself": {`{"lockfileVersion":2,"packages":{"node_modules/a":{"version":"1.0.0"}},"dependencies":{"a":{"version":"1.0.0"}}}`, "a@1.0.0"},
		"alias":                    {`{"lockfileVersion":1,"dependencies":{"old":{"version":"npm:@x/lodash@4.17.4"}}}`, "@x/lodash@4.17.4"},
	} {
		items, ok := npmLock([]byte(c[0]), "package-lock.json")
		var got []string
		for _, p := range items {
			got = append(got, p.Package+"@"+p.Version)
		}
		if s := strings.Join(got, " "); !ok || s != c[1] {
			t.Errorf("%s: %v %q, want %q", name, ok, s, c[1])
		}
	}
	if _, ok := npmLock([]byte(`{"lockfileVersion":4}`), ""); ok {
		t.Error("an unknown lockfile version must not count as read")
	}
}

// apt-mark hold keeps a package at an old version; it must not leave the inventory.
func TestDpkgStatusKeepsHeldPackages(t *testing.T) {
	for status, want := range map[string]int{
		"install ok installed": 1, "hold ok installed": 1, "install ok triggers-pending": 1, "install ok unpacked": 1,
		"deinstall ok config-files": 0, "install ok not-installed": 0, "install ok half-installed": 0, "": 0,
	} {
		if got := len(parseDpkgStatus(fmt.Sprintf("Package: sudo\nStatus: %s\nVersion: 1.9.13p3-1\n", status), "Debian:12", "")); got != want {
			t.Errorf("%q: %d packages, want %d", status, got, want)
		}
	}
}
