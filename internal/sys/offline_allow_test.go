package sys

import (
	"slices"
	"testing"
)

// M1: no allow-listed package-manager command line may reach the network or
// refresh a cache. Each one must carry the offline flag named for it.
func TestPackageManagerCommandsAreOffline(t *testing.T) {
	seen := 0
	for _, argv := range allowed {
		flag, known := packageManagerOffline[argv[0]]
		if !known {
			if slices.Contains(packageManagers, argv[0]) {
				t.Errorf("%q is a package manager without an entry in packageManagerOffline", argv)
			}
			continue
		}
		seen++
		if !slices.Contains(argv[1:], flag) {
			t.Errorf("%q lacks the offline flag %s", argv, flag)
		}
	}
	if seen < 4 {
		t.Fatalf("expected the apt-get, dnf, yum and rpm entries, saw %d", seen)
	}
	for name := range packageManagerOffline {
		if !slices.Contains(packageManagers, name) {
			t.Errorf("%s is missing from packageManagers", name)
		}
	}
	// The online forms are refused outright.
	for _, bad := range [][]string{
		{"dnf", "-q", "updateinfo", "list", "--security"},
		{"yum", "-q", "updateinfo", "list", "security"},
		{"dnf", "-q", "-C", "updateinfo", "list", "--security", "--refresh"},
		{"apt-get", "update"},
		{"apt-get", "-s", "upgrade"},
		{"apt-get", "dist-upgrade"},
		{"zypper", "list-patches"},
		{"apk", "version"},
	} {
		if IsAllowed(bad[0], bad[1:]) {
			t.Errorf("online or unlisted form is allowed: %q", bad)
		}
	}
	if !IsAllowed("apt-get", AptSimulate) || !IsAllowed("dnf", []string{"-q", "-C", "updateinfo", "list", "--security"}) {
		t.Error("the offline forms must stay allowed")
	}
}

// A large package database is read whole; other files keep the 4 MiB limit.
func TestReadLimitForPackageDatabases(t *testing.T) {
	for p, want := range map[string]int{
		"/var/lib/dpkg/status":                                 maxPackageDB,
		"/lib/apk/db/installed":                                maxPackageDB,
		"/var/lib/docker/overlay2/ab/diff/var/lib/dpkg/status": maxPackageDB,
		"/etc/ssh/sshd_config":                                 maxRead,
		"/var/lib/dpkg/status-old":                             maxRead,
	} {
		if got := readLimit(p); got != want {
			t.Errorf("readLimit(%s) = %d, want %d", p, got, want)
		}
	}
}
