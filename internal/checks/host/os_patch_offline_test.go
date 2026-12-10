package host

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// failingRun is a System whose commands run and fail with the given output,
// which the in-memory Fake cannot express.
type failingRun struct {
	*sys.Fake
	out map[string]string
}

func (f failingRun) Run(_ context.Context, name string, args ...string) (string, error) {
	if !sys.IsAllowed(name, args) {
		return "", sys.ErrNotAllowed
	}
	if out, ok := f.out[name]; ok {
		return out, errors.New("exit status 1")
	}
	return "", fs.ErrNotExist
}

// M1: with -C a missing metadata cache, or any other failure of an installed
// package manager, is Incomplete, never a pass or a silent skip.
func TestPackageCheckIncompleteWhenCacheMissing(t *testing.T) {
	run := check.Get("HOST-PKG-001").Run
	for _, c := range []struct {
		name string
		out  map[string]string
		want string
	}{
		{"dnf4 no cache", map[string]string{"dnf": "Error: Cache-only enabled but no cache for 'baseos'\n"}, "metadata cache is missing"},
		{"dnf5 no cache", map[string]string{"dnf": "Cache-only enabled but no cache for repository \"fedora\"\n"}, "metadata cache is missing"},
		{"yum no cache", map[string]string{"yum": "Error: Cannot retrieve repository metadata (repomd.xml) for repository: base. Cache only\n"}, "metadata cache is missing"},
		{"dnf other failure", map[string]string{"dnf": "Error: Failed to load plugin\n"}, "could not list security advisories"},
		{"apt failure", map[string]string{"apt-get": "E: Could not open file /var/lib/apt/lists/x\n"}, "could not simulate"},
	} {
		rs := run(context.Background(), failingRun{&sys.Fake{}, c.out})
		if len(rs) != 1 || rs[0].Status != check.Incomplete || !strings.Contains(rs[0].Message, c.want) {
			t.Errorf("%s: want Incomplete with %q, got %+v", c.name, c.want, rs)
		}
	}
	// No package manager at all is still a skip, and so is a dry run.
	if rs := run(context.Background(), &sys.Fake{}); len(rs) != 1 || rs[0].Status != check.Skip {
		t.Errorf("no package manager: %+v", rs)
	}
}

// Coordinator item 1: a kernel update that apt-get upgrade keeps back has an
// Inst line in the simulated dist-upgrade and must fail the check.
func TestAptKeptBackKernelIsCounted(t *testing.T) {
	key := "apt-get " + strings.Join(sys.AptSimulate, " ")
	out := "Reading package lists...\nThe following NEW packages will be installed:\n  linux-image-6.8.0-52-generic linux-modules-6.8.0-52-generic\n" +
		"Inst linux-modules-6.8.0-52-generic (6.8.0-52.53 Ubuntu:24.04/noble-security [amd64])\n" +
		"Inst linux-image-6.8.0-52-generic (6.8.0-52.53 Ubuntu:24.04/noble-security [amd64])\n" +
		"Inst linux-image-generic [6.8.0-51.52] (6.8.0-52.53 Ubuntu:24.04/noble-security [amd64])\n" +
		"Inst vim [2:9.1.0016-1ubuntu7.5] (2:9.1.0016-1ubuntu7.6 Ubuntu:24.04/noble-updates [amd64])\n"
	rs := check.Get("HOST-PKG-001").Run(context.Background(), &sys.Fake{Commands: map[string]string{key: out}})
	if len(rs) != 1 || rs[0].Status != check.Fail || !strings.HasPrefix(rs[0].Message, "3 security updates") {
		t.Fatalf("kept-back kernel must be counted: %+v", rs)
	}
	if !strings.Contains(strings.Join(rs[0].Evidence, " "), "linux-image-6.8.0-52-generic") {
		t.Errorf("evidence: %v", rs[0].Evidence)
	}
	// The plain upgrade form, which hides those lines, is no longer runnable.
	if sys.IsAllowed("apt-get", []string{"-s", "upgrade"}) {
		t.Error("apt-get -s upgrade must be off the allow-list")
	}
	quiet := "Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
	if rs := check.Get("HOST-PKG-001").Run(context.Background(), &sys.Fake{Commands: map[string]string{key: quiet}}); rs[0].Status != check.Pass {
		t.Errorf("up to date host: %+v", rs)
	}
}

// Coordinator item 2: Alpine, SLES, openSUSE Leap and Ubuntu 26.10 rows, and
// the narrow use of ID_LIKE.
func TestOSEOLNewRowsAndIDLike(t *testing.T) {
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		osr        map[string]string
		bad, known bool
		via        string
	}{
		{map[string]string{"ID": "alpine", "VERSION_ID": "3.23.2"}, false, true, ""},
		{map[string]string{"ID": "alpine", "VERSION_ID": "3.21.4"}, true, true, ""}, // ended 2026-11-01
		{map[string]string{"ID": "alpine", "VERSION_ID": "3.12.0"}, true, true, ""}, // older than every row
		{map[string]string{"ID": "alpine", "VERSION_ID": "3.40.0"}, false, false, ""},
		{map[string]string{"ID": "sles", "VERSION_ID": "15.7"}, false, true, ""},
		{map[string]string{"ID": "sles", "VERSION_ID": "15.6"}, true, true, ""},
		{map[string]string{"ID": "sles", "VERSION_ID": "15"}, true, true, ""},
		{map[string]string{"ID": "sles", "VERSION_ID": "12.5"}, true, true, ""},
		{map[string]string{"ID": "sles", "VERSION_ID": "16.0"}, false, true, ""},
		{map[string]string{"ID": "opensuse-leap", "VERSION_ID": "15.6", "ID_LIKE": "suse opensuse"}, true, true, ""},
		{map[string]string{"ID": "opensuse-leap", "VERSION_ID": "16.0", "ID_LIKE": "suse opensuse"}, false, false, ""}, // no vendor end date yet
		{map[string]string{"ID": "ubuntu", "VERSION_ID": "26.10"}, false, true, ""},
		{map[string]string{"ID": "fedora", "VERSION_ID": "45"}, false, false, ""}, // not verified, so unknown
		{map[string]string{"ID": "cloudlinux", "VERSION_ID": "8.10", "ID_LIKE": "rhel fedora centos"}, false, true, "rhel"},
		{map[string]string{"ID": "eurolinux", "VERSION_ID": "7.9", "ID_LIKE": "rhel fedora"}, true, true, "rhel"},
		{map[string]string{"ID": "pop", "VERSION_ID": "22.04", "ID_LIKE": "ubuntu debian"}, false, true, "ubuntu"},
		{map[string]string{"ID": "linuxmint", "VERSION_ID": "21.3", "ID_LIKE": "ubuntu debian"}, false, false, ""},
		{map[string]string{"ID": "linuxmint", "VERSION_ID": "6", "ID_LIKE": "debian"}, false, false, ""}, // LMDE 6 is not Debian 6
		{map[string]string{"ID": "devuan", "VERSION_ID": "5", "ID_LIKE": "debian"}, false, false, ""},
		{map[string]string{"ID": "amzn", "VERSION_ID": "2023", "ID_LIKE": "fedora"}, false, true, ""},
	} {
		_, bad, known, _, via := osEOLRelease(tc.osr, now)
		if bad != tc.bad || known != tc.known || via != tc.via {
			t.Errorf("%v: bad=%v known=%v via=%q, want %v %v %q", tc.osr, bad, known, via, tc.bad, tc.known, tc.via)
		}
	}
	for k, v := range eol {
		if _, err := time.Parse("2006-01-02", v); err != nil {
			t.Errorf("row %s has a bad date %q", k, v)
		}
	}
	f := &sys.Fake{Files: map[string]string{"/etc/os-release": "ID=cloudlinux\nID_LIKE=\"rhel fedora centos\"\nVERSION_ID=\"7.9\"\nPRETTY_NAME=\"CloudLinux 7.9\"\n"}}
	if r := run(t, "HOST-OS-001", f); r.Status != check.Fail || !strings.Contains(r.Target, "ID_LIKE=rhel") {
		t.Errorf("a RHEL 7 rebuild should fail and say how it was matched: %+v", r)
	}
}
