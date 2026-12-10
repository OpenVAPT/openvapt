package host

import (
	"io/fs"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Regression tests for the independent review of 2026-12-09.

func rootDir(f *sys.Fake, p string, mode fs.FileMode, gid int) {
	f.Infos[p] = sys.FileInfo{Path: p, Mode: fs.ModeDir | mode, IsDir: true, GID: gid}
}

func TestLoaderFollowsIncludeLines(t *testing.T) {
	f := empty()
	f.Files["/etc/ld.so.conf"] = "include /etc/ld.so.extra/*.conf\n"
	f.Files["/etc/ld.so.extra/app.conf"] = "/opt/app/lib\n"
	rootDir(f, "/opt/app/lib", 0o777, 0)
	want(t, "HOST-FS-024", f, check.Fail, "/opt/app/lib")
	rootDir(f, "/opt/app/lib", 0o755, 0)
	want(t, "HOST-FS-024", f, check.Pass, "")
	// A relative pattern is read against the folder of the including file.
	g := empty()
	g.Files["/etc/ld.so.conf"] = "include ld.so.extra/*.conf\n"
	g.Files["/etc/ld.so.extra/app.conf"] = "/opt/app/lib\n"
	rootDir(g, "/opt/app/lib", 0o775, 0)
	want(t, "HOST-FS-024", g, check.Fail, "/opt/app/lib")
	// An include that points outside /etc is not followed, and says so.
	h := empty()
	h.Files["/etc/ld.so.conf"] = "include /srv/libs/*.conf\n"
	want(t, "HOST-FS-024", h, check.Incomplete, "")
}

func TestLoaderDebianStaffFolder(t *testing.T) {
	staff := func(marker bool, mode fs.FileMode, gid int) *sys.Fake {
		f := empty()
		f.Files["/etc/ld.so.conf"] = "/usr/local/lib\n"
		f.Files["/etc/group"] = "root:x:0:\nstaff:x:50:\nusers:x:100:\n"
		rootDir(f, "/usr/local/lib", mode, gid)
		if marker {
			f.Files["/etc/staff-group-for-usr-local"] = ""
		}
		return f
	}
	want(t, "HOST-FS-024", staff(true, fs.ModeSetgid|0o775, 50), check.Pass, "Debian Policy 9.1.2")
	want(t, "HOST-FS-024", staff(false, fs.ModeSetgid|0o775, 50), check.Fail, "/usr/local/lib")
	want(t, "HOST-FS-024", staff(true, fs.ModeSetgid|0o775, 100), check.Fail, "/usr/local/lib")
	want(t, "HOST-FS-024", staff(true, 0o777, 50), check.Fail, "/usr/local/lib")
}

func sshdContexts(root, others string) *sys.Fake {
	f := empty()
	for _, c := range []string{"user=nobody,host=localhost,addr=127.0.0.1", "user=root,host=localhost,addr=192.0.2.1", "user=nobody,host=localhost,addr=192.0.2.1"} {
		f.Commands["sshd -T -C "+c] = others
	}
	f.Commands["sshd -T -C user=root,host=localhost,addr=127.0.0.1"] = root
	return f
}

// A limit set only under a Match block applies to the matching connections
// and must not stand in for the global value.
func TestSSHLimitsUnderMatchDoNotSatisfyTheGlobalRule(t *testing.T) {
	const tight = "permitrootlogin no\nmaxstartups 10:30:60\nmaxsessions 10\nclientaliveinterval 300\nclientalivecountmax 3\n"
	const loose = "permitrootlogin no\nmaxstartups 10:30:60\nmaxsessions 10\nclientaliveinterval 0\nclientalivecountmax 3\n"
	want(t, "HOST-SSH-014", sshdContexts(tight, loose), check.Fail, "clientaliveinterval 0")
	want(t, "HOST-SSH-014", sshdContexts(tight, tight), check.Pass, "")
	want(t, "HOST-SSH-014", sshdContexts(tight, "permitrootlogin no\nmaxstartups 10:30:60\nmaxsessions 64\nclientaliveinterval 300\nclientalivecountmax 3\n"), check.Fail, "maxsessions 64")
	want(t, "HOST-SSH-014", sshdContexts(tight, "permitrootlogin no\nmaxstartups 10:30:60\nmaxsessions 10\nclientaliveinterval 300\nclientalivecountmax 0\n"), check.Fail, "clientalivecountmax 0")
	// The same from the files, when sshd -T is not available.
	const global = "MaxStartups 10:30:60\nMaxSessions 10\nClientAliveCountMax 3\n"
	f := empty()
	f.Files["/etc/ssh/sshd_config"] = global + "Match User deploy\n  ClientAliveInterval 300\n"
	want(t, "HOST-SSH-014", f, check.Fail, "clientaliveinterval 0")
	f.Files["/etc/ssh/sshd_config"] = global + "ClientAliveInterval 300\nMatch User deploy\n  ClientAliveInterval 0\n"
	want(t, "HOST-SSH-014", f, check.Pass, "")
}

func TestSSHQuotedValueInTheConfigFile(t *testing.T) {
	f := empty()
	f.Files["/etc/ssh/sshd_config"] = "PermitRootLogin=\"yes\"\n"
	want(t, "HOST-SSH-001", f, check.Fail, "permitrootlogin yes")
	f.Files["/etc/ssh/sshd_config"] = "PermitRootLogin \"no\"\n"
	want(t, "HOST-SSH-001", f, check.Pass, "")
}

func TestSudoDefaultsLastLineWinsPerScope(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       check.Status
	}{
		{"off then on", "Defaults !authenticate\nDefaults authenticate\n", check.Pass},
		{"on then off", "Defaults authenticate\nDefaults !authenticate\n", check.Fail},
		{"off for one user, on globally afterwards", "Defaults:deploy !authenticate\nDefaults authenticate\n", check.Fail},
		{"long timeout then the default", "Defaults timestamp_timeout=60\nDefaults timestamp_timeout=5\n", check.Pass},
		{"env_reset off then on", "Defaults !env_reset\nDefaults env_reset\n", check.Pass},
		{"env_keep lines all count", "Defaults env_keep += \"LD_PRELOAD\"\nDefaults env_keep += \"LANG\"\n", check.Fail},
	} {
		f := empty()
		f.Files["/etc/sudoers"] = tc.text
		if r := run(t, "HOST-SUDO-002", f); r.Status != tc.want {
			t.Errorf("%s: want %s, got %s %v", tc.name, tc.want, r.Status, r.Evidence)
		}
	}
}

func TestCryptoPolicyADSupportLegacy(t *testing.T) {
	if cryptoPolicyIssue("DEFAULT:AD-SUPPORT-LEGACY") == "" {
		t.Error("AD-SUPPORT-LEGACY turns RC4 and MD5 back on for Kerberos and must be reported")
	}
	if why := cryptoPolicyIssue("DEFAULT:NO-SHA1"); why != "" {
		t.Errorf("a hardening subpolicy must pass, got %q", why)
	}
}
