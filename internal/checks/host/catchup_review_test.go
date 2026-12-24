package host

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

func linkTo(p, target string) sys.FileInfo {
	return sys.FileInfo{Path: p, Mode: fs.ModeSymlink | 0o777, Target: &sys.FileInfo{Path: target, Mode: fs.ModeDir | 0o755, IsDir: true}}
}

// A folder that is a link is not followed, so it must never count as clean.
func TestLinkedFoldersAreNotClean(t *testing.T) {
	for _, id := range []string{"HOST-FS-004", "HOST-FS-014", "HOST-FS-015"} {
		f := &sys.Fake{
			Files: map[string]string{"/etc/passwd": "root:x:0:0::/root:/bin/sh\n", "/etc/group": "root:x:0:\n"},
			Infos: map[string]sys.FileInfo{"/srv": linkTo("/srv", "/data/srv"), "/opt/x": {Path: "/opt/x", Mode: 0o755}},
		}
		if r := run(t, id, f); r.Status != check.Incomplete || !strings.Contains(strings.Join(r.Evidence, "\n"), "/srv is a symbolic link") {
			t.Errorf("%s: a linked folder gives %s %q", id, r.Status, r.Evidence)
		}
		f.Infos["/srv"] = linkTo("/srv", "/opt/srv") // /opt is looked at anyway
		if r := run(t, id, f); r.Status != check.Pass {
			t.Errorf("%s: a link into a folder that is looked at gives %s %q", id, r.Status, r.Evidence)
		}
	}
}

func TestSudoersFilesThatAreNotSeen(t *testing.T) {
	read := func(files map[string]string) sudoersView {
		return readSudoers(t.Context(), &sys.Fake{Files: files})
	}
	if v := read(map[string]string{"/etc/sudoers": "@include /etc/sudoers.%h\n"}); len(v.Unreadable) != 1 {
		t.Errorf("host name escape: %+v", v.Unreadable)
	}
	deep := map[string]string{"/etc/sudoers": "@include /etc/s0\n"}
	for i := range 12 {
		deep["/etc/s"+string(rune('a'+i))] = "@include /etc/s" + string(rune('b'+i)) + "\n"
	}
	deep["/etc/s0"] = "@include /etc/sa\n"
	if v := read(deep); len(v.Unreadable) != 1 {
		t.Errorf("deep include: %+v", v.Unreadable)
	}
	v := read(map[string]string{"/etc/sudoers": "deploy ALL=(ALL) ALL # note\nalice, #1001 ALL=(ALL) ALL\n"})
	if len(v.Lines) != 2 || v.Lines[0].Text != "deploy ALL=(ALL) ALL" || v.Lines[1].Text != "alice, #1001 ALL=(ALL) ALL" {
		t.Errorf("%+v", v.Lines)
	}
}

func TestSudoRunAsLastEntryDecides(t *testing.T) {
	for list, want := range map[string]bool{
		"ALL": true, "ALL, !root": false, "ALL, !#0": false, "!root, ALL": true, "root": true, "www-data": false, "": false,
		"ALL, !NOROOT": false, "!!root": true, "ALL : ALL": true,
	} {
		if got := sudoRunsAsRoot(list, map[string][]string{"Runas_Alias NOROOT": {"root"}}); got != want {
			t.Errorf("(%s): %v", list, got)
		}
	}
}

func TestComposeFileNotReadIsNamed(t *testing.T) {
	const p = "/srv/app/compose.yml"
	f := &sys.Fake{Files: map[string]string{"/etc/docker/daemon.json": "{}", p: "services:\n"}, Infos: map[string]sys.FileInfo{p: linkTo(p, "/elsewhere/compose.yml")}}
	if r := run(t, "HOST-CTR-015", f); r.Status != check.Incomplete || !strings.Contains(strings.Join(r.Evidence, "\n"), p) {
		t.Errorf("got %s %q", r.Status, r.Evidence)
	}
}

// Package managers keep the previous kernel. Its flaws are one line that says
// so, and the current kernel is judged on its own.
func TestKeptOlderKernelIsSaid(t *testing.T) {
	const rel = "ID=rhel\nVERSION_ID=9.4\n"
	line := func(v string) string { return "openssl\t1:" + v + "\topenssl-" + v + ".src.rpm\t(none)\n" }
	f := rpmHost(t, rel, rpmLong, line("3.0.7-27.el9")+line("3.0.7-28.el9_4"))
	rs := runCVE("HOST-CVE-001", f)
	if len(rs) != 1 || rs[0].Status != check.Fail || !strings.Contains(rs[0].Target, "(older version)") || !strings.Contains(rs[0].Evidence[0], "1:3.0.7-28.el9_4") {
		t.Errorf("%+v", rs)
	}
	f = rpmHost(t, rel, rpmLong, line("3.0.7-26.el9")+line("3.0.7-27.el9"))
	if rs = runCVE("HOST-CVE-001", f); len(rs) != 1 || !strings.Contains(rs[0].Message, "openssl 1:3.0.7-27.el9") || strings.Contains(rs[0].Target, "older") {
		t.Errorf("a flaw of the newest version is reported for it: %+v", rs)
	}
}

// The previous kernel stays installed after an update. When the newest one is
// running, the flaws of the older one are not in use.
func TestOlderKernelThatIsNotRunning(t *testing.T) {
	const rel = "ID=rhel\nVERSION_ID=9.4\n"
	pkgs := "kernel-core\t0:5.14.0-427.13.1.el9_4\topenssl-3.0.7-27.el9.src.rpm\t(none)\nkernel-core\t0:5.14.0-427.20.1.el9_4\topenssl-3.0.7-28.el9.src.rpm\t(none)\n"
	f := rpmHost(t, rel, rpmLong, pkgs)
	f.Files[collect.LabSnapshotPath] = strings.ReplaceAll(strings.ReplaceAll(f.Files[collect.LabSnapshotPath], `"openssl"`, `"kernel-core"`), "1:3.0.7-28.el9_4", "0:5.14.0-427.20.1.el9_4")
	for _, id := range []string{"HOST-CVE-001", "HOST-CVE-002"} {
		for uname, want := range map[string]check.Status{
			"5.14.0-427.20.1.el9_4.x86_64": check.Pass, // the newest one runs
			"5.14.0-427.13.1.el9_4.x86_64": check.Fail, // no restart since the update
			"6.1.0-custom":                 check.Fail, // not one of them
			"":                             check.Fail, // not known
		} {
			delete(f.Commands, "uname -r")
			if uname != "" {
				f.Commands["uname -r"] = uname + "\n"
			}
			rs := runCVE(id, f)
			if len(rs) != 1 || rs[0].Status != want {
				t.Errorf("%s with %q running: %+v", id, uname, rs)
			} else if want == check.Pass && !strings.Contains(strings.Join(rs[0].Evidence, "\n"), "kernel-core 0:5.14.0-427.13.1.el9_4") {
				t.Errorf("%s does not name the older kernel: %q", id, rs[0].Evidence)
			}
		}
	}
	item := func(name, version string) collect.Installed {
		return collect.Installed{Package: name, Version: version, Source: "linux", Ecosystem: "Ubuntu:24.04:LTS"}
	}
	items := []collect.Installed{item("linux-image-6.8.0-51-generic", "6.8.0-51.52"), item("linux-modules-6.8.0-51-generic", "6.8.0-51.52"), item("linux-image-6.8.0-100-generic", "6.8.0-100.100"), item("linux-modules-6.8.0-100-generic", "6.8.0-100.100"), item("bash", "5.2")}
	rest, note := idleKernels(t.Context(), &sys.Fake{Commands: map[string]string{"uname -r": "6.8.0-100-generic"}}, items)
	if len(rest) != 3 || !strings.Contains(note, "linux-image-6.8.0-51-generic") {
		t.Errorf("Ubuntu: %+v %q", rest, note)
	}
	items = []collect.Installed{{Package: "kernel-default", Version: "0:6.4.0-150600.23.7.3", Ecosystem: "SUSE:x"}, {Package: "kernel-default", Version: "0:6.4.0-150600.23.25.1", Ecosystem: "SUSE:x"}}
	if rest, _ = idleKernels(t.Context(), &sys.Fake{Commands: map[string]string{"uname -r": "6.4.0-150600.23.25-default"}}, items); len(rest) != 1 {
		t.Errorf("SUSE: %+v", rest)
	}
}

func TestContainerWithUnknownUser(t *testing.T) {
	const dir = "/var/lib/docker/containers/abc/"
	for config, want := range map[string]check.Status{`{"ReadonlyRootfs":false}`: check.Incomplete, `{"ReadonlyRootfs":true}`: check.Pass} {
		f := &sys.Fake{Files: map[string]string{dir + "hostconfig.json": config, dir + "config.v2.json": `{"Config":{"User":`}}
		if r := run(t, "HOST-CTR-013", f); r.Status != want {
			t.Errorf("%s: %s %s", config, r.Status, r.Message)
		}
	}
}

func TestGroupFileNotReadInFull(t *testing.T) {
	for _, id := range []string{"HOST-DKR-001", "HOST-CTR-008", "HOST-USR-011"} {
		f := &sys.Fake{
			Files:           map[string]string{"/etc/group": "root:x:0:\n", "/etc/passwd": "root:x:0:0::/root:/bin/sh\n", "/etc/docker/daemon.json": "{}"},
			Infos:           map[string]sys.FileInfo{"/var/run/docker.sock": {Path: "/var/run/docker.sock", Mode: fs.ModeSocket | 0o660}},
			IncompleteFiles: map[string]bool{"/etc/group": true},
		}
		if r := run(t, id, f); r.Status != check.Incomplete {
			t.Errorf("%s, cut group file: %s %s", id, r.Status, r.Message)
		}
		f.IncompleteFiles, f.Denied = nil, map[string]bool{"/etc/group": true}
		if r := run(t, id, f); r.Status != check.Incomplete {
			t.Errorf("%s, unreadable group file: %s %s", id, r.Status, r.Message)
		}
	}
}

func TestSudoCommandsThatOpenAPrompt(t *testing.T) {
	for command, want := range map[string]check.Status{
		"/usr/bin/git -C /srv/app log":                                        check.Fail,
		"/usr/bin/git --no-pager -C /srv/app log":                             check.Pass,
		"/usr/bin/git -C /srv/app fetch":                                      check.Pass,
		"/usr/bin/apt-get upgrade":                                            check.Fail,
		"/usr/bin/apt-get -o Dpkg\\:\\:Options\\:\\:=--force-confold upgrade": check.Pass,
		"/usr/bin/apt-get update":                                             check.Pass,
		"NOEXEC: /usr/bin/git log":                                            check.Pass,
		"sudoedit":                                                            check.Fail,
		"sudoedit /etc/sudoers":                                               check.Fail,
		"sudoedit /etc/sudoers.d/app":                                         check.Fail,
		"sudoedit /etc/nginx/conf.d/*":                                        check.Fail,
		"sudoedit /etc/nginx/nginx.conf":                                      check.Pass,
		"sudoedit /etc/passwd-notes":                                          check.Pass,
	} {
		f := hygieneFake()
		f.Files["/etc/sudoers"] = "deploy ALL=(root) " + command + "\n"
		if r := run(t, "HOST-SUDO-004", f); r.Status != want {
			t.Errorf("%s: %s %q", command, r.Status, r.Evidence)
		}
	}
}

type denyGlob struct{ *sys.Fake }

func (denyGlob) Glob(string) ([]string, error) { return nil, fs.ErrPermission }

func TestSudoersFolderThatCannotBeListed(t *testing.T) {
	v := readSudoers(t.Context(), denyGlob{&sys.Fake{Files: map[string]string{"/etc/sudoers": "@includedir /etc/sudoers.d\n"}}})
	if len(v.Unreadable) != 1 || v.Unreadable[0] != "/etc/sudoers.d" {
		t.Errorf("%q", v.Unreadable)
	}
}

func TestSyslogInputsBroughtFromElsewhere(t *testing.T) {
	for text, want := range map[string]int{
		"$IncludeConfig /etc/rsyslog.d/*.conf\n":                              0,
		"include(file=\"/etc/rsyslog.d/*.conf\" mode=\"optional\")\n":         0,
		"$IncludeConfig /run/rsyslog/additional-log-sockets.conf\n":           0,
		"include(mode=\"optional\" file=\"/etc/rsyslog.d/*.yaml\")\n":         1,
		"$IncludeConfig /opt/log/*.conf\n#$IncludeConfig /opt/other/*.conf\n": 1,
	} {
		if got := syslogElsewhere("rsyslog", strings.Join(activeLines(text), "\n")); len(got) != want {
			t.Errorf("%q: %q", text, got)
		}
	}
	if got := syslogElsewhere("syslog-ng", "@include \"scl.conf\"\n@include \"/etc/syslog-ng/conf.d/*.conf\"\n@include \"conf.d/*.conf\"\n@include \"/srv/x.conf\"\n"); len(got) != 1 {
		t.Errorf("syslog-ng: %q", got)
	}
	if got := syslogReceivers("syslog-ng", "source s_net { default-network-drivers(); };"); len(got) != 2 || got[514] {
		t.Errorf("default-network-drivers: %v", got)
	}
}

func TestSwitchedOffAptEntry(t *testing.T) {
	const off = "Types: deb\nURIs: http://a.test/\nEnabled: no\nCheck-Valid-Until: no\n"
	for text, want := range map[string]check.Status{off: check.Pass, off + "\nTypes: deb\nURIs: http://b.test/\nCheck-Date: no\n": check.Fail} {
		if r := run(t, "HOST-PKG-007", &sys.Fake{Files: map[string]string{"/etc/apt/sources.list.d/a.sources": text}}); r.Status != want {
			t.Errorf("%q: %s %q", text, r.Status, r.Evidence)
		}
	}
}

func TestPrivateGroupOfAnAccount(t *testing.T) {
	const passwd = "root:x:0:0::/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n"
	for _, c := range []struct {
		name, group string
		file, home  fs.FileMode
		want        check.Status
	}{
		{"only the account is in the group", "ann:x:1000:\n", 0o660, 0o755, check.Pass},
		{"others may read, but the home folder stops them", "ann:x:1000:\n", 0o664, 0o750, check.Pass},
		{"others may read and pass the home folder", "ann:x:1000:\n", 0o664, 0o755, check.Fail},
		{"another member", "ann:x:1000:bob\n", 0o660, 0o750, check.Fail},
		{"a member from a directory service", "ann:x:1000:remote\n", 0o660, 0o750, check.Fail},
		{"a group that is not listed", "other:x:5:\n", 0o660, 0o750, check.Fail},
	} {
		f := &sys.Fake{Files: map[string]string{"/etc/passwd": passwd, "/etc/group": c.group}, Infos: map[string]sys.FileInfo{
			"/home/ann":        {Path: "/home/ann", Mode: fs.ModeDir | c.home, IsDir: true, UID: 1000, GID: 1000},
			"/home/ann/.npmrc": {Path: "/home/ann/.npmrc", Mode: c.file, UID: 1000, GID: 1000},
		}}
		if r := run(t, "HOST-SEC-002", f); r.Status != c.want {
			t.Errorf("%s: %s %q", c.name, r.Status, r.Evidence)
		}
	}
}
