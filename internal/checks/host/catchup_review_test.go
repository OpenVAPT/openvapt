package host

import (
	"context"
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
	"github.com/openvapt/openvapt/internal/vulndb"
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

// The running kernel says nothing about one of another series beside it.
func TestKernelOfAnotherSeriesIsJudged(t *testing.T) {
	item := func(release, source string) collect.Installed {
		return collect.Installed{Package: "linux-image-" + release + "-generic", Version: release + ".1", Source: source, Ecosystem: "Ubuntu:22.04:LTS"}
	}
	items := []collect.Installed{item("5.15.0-90", "linux"), item("5.15.0-100", "linux"), item("6.8.0-40", "linux-hwe-6.8"), item("6.8.0-60", "linux-hwe-6.8")}
	rest, note := idleKernels(t.Context(), &sys.Fake{Commands: map[string]string{"uname -r": "5.15.0-100-generic"}}, items)
	if len(rest) != 3 || strings.Contains(note, "6.8.0") || !strings.Contains(note, "5.15.0-90") {
		t.Errorf("%+v %q", rest, note)
	}
}

// The running kernel is never left out, whatever the form of its version.
func TestRunningKernelIsAlwaysJudged(t *testing.T) {
	for _, c := range []struct{ eco, older, newer, uname string }{
		{"AlmaLinux:8", "4.18.0-553.el8_10", "4.18.0-553.16.1.el8_10", "4.18.0-553.el8_10.x86_64"},
		{"Debian:13", "6.12.94+deb13-amd64", "6.12.100+deb13-amd64", "6.12.94+deb13-amd64"},
		{"Debian:12", "6.12.9+bpo-amd64", "6.12.12+bpo-amd64", "6.12.9+bpo-amd64"},
	} {
		item := func(release string) collect.Installed {
			if strings.HasPrefix(c.eco, "Debian") {
				return collect.Installed{Ecosystem: c.eco, Package: "linux-image-" + release, Version: strings.TrimSuffix(release, "-amd64") + "-1", Source: "linux"}
			}
			return collect.Installed{Ecosystem: c.eco, Package: "kernel-core", Version: "0:" + release, Source: "kernel"}
		}
		items := []collect.Installed{item(c.newer), item(c.older)}
		if rest, note := idleKernels(t.Context(), &sys.Fake{Commands: map[string]string{"uname -r": c.uname}}, items); len(rest) != 2 || note != "" {
			t.Errorf("%s running: left out, %q", c.uname, note)
		}
		if rest, _ := idleKernels(t.Context(), &sys.Fake{Commands: map[string]string{"uname -r": c.newer}}, items); len(rest) != 1 {
			t.Errorf("%s running: %+v", c.newer, rest)
		}
		if !kernelLess(c.older, c.newer) || kernelLess(c.newer, c.older) {
			t.Errorf("%s is older than %s", c.older, c.newer)
		}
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
		"/usr/bin/git -C /srv/app log":                         check.Fail,
		"/usr/bin/git --no-pager -C /srv/app log":              check.Pass,
		"/usr/bin/git config --system safe.directory /srv/app": check.Pass, "/usr/bin/git tag v1": check.Pass, "/usr/bin/git -C /srv/app fetch origin branch": check.Pass,
		"/usr/bin/git -C /srv/app branch": check.Fail, "/usr/bin/git config --list": check.Fail, "/usr/bin/git config --global x.y /srv/a-l": check.Pass, "/usr/bin/git config --get-all user.name": check.Fail,
		"/usr/bin/git -p status": check.Fail, "/usr/bin/git stash show": check.Fail, "/usr/bin/git branch --all": check.Fail, "/usr/bin/git tag -n": check.Fail, "/usr/bin/git branch -d old": check.Pass,
		"/usr/bin/git config --get user.name": check.Pass, "/usr/bin/git tag -a v2 -m x": check.Pass, "/usr/bin/git tag -v v1": check.Pass, "/usr/bin/git branch -r -d origin/x": check.Pass,
		"/usr/bin/git branch -vv": check.Fail, "/usr/bin/git tag -l v1": check.Fail, "/usr/bin/git --git-dir /srv/app/.git show HEAD": check.Fail,
		"/usr/bin/apt-get -s upgrade": check.Pass, "/usr/bin/apt-get --download-only upgrade": check.Pass, "/usr/bin/apt-get -o Dpkg\\:\\:Options\\:\\:=--force-confask upgrade": check.Fail,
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
		"sudoedit /etc/shado?":                                                check.Fail,
		"sudoedit /etc/shado[w]":                                              check.Fail,
		"/usr/bin/git branch -a -v":                                           check.Fail, "/usr/bin/git branch -a --sort=-committerdate": check.Fail, "/usr/bin/git branch --sort refname": check.Fail,
		"/usr/bin/git tag --sort=-creatordate": check.Fail, "/usr/bin/git tag --column": check.Fail, "/usr/bin/git branch --show-current": check.Pass,
		"/usr/bin/git branch --unset-upstream": check.Pass, "/usr/bin/git branch -f main v1": check.Pass, "/usr/bin/dpkg-query": check.Fail, "/usr/bin/dpkg-query *": check.Fail,
		"/usr/bin/git range-diff a b c":                     check.Fail,
		"/usr/bin/git format-patch --stdout HEAD~1":         check.Fail,
		"/usr/bin/git format-patch -o /srv/out HEAD~1":      check.Pass,
		"/usr/bin/apt changelog bash":                       check.Fail,
		"/usr/bin/dpkg -l":                                  check.Fail,
		"/usr/bin/dpkg-query --list":                        check.Fail,
		"/usr/bin/dpkg --no-pager -l":                       check.Pass,
		"NOEXEC: /usr/bin/dpkg -l":                          check.Pass,
		"sudoedit /etc/nginx/sites-available/shop[12].conf": check.Pass, "sudoedit /srv/app/conf?.ini": check.Pass,
		"sudoedit /etc/[!a]asswd": check.Fail, "sudoedit /etc/sudoers.?/app": check.Fail, "sudoedit /srv/a.conf /???/x": check.Fail,
		"sudoedit /roo?/.ssh/authorized_keys": check.Fail, "sudoedit /etc/shado[[:alpha:]]": check.Fail,
		`sudoedit /etc/shado[[\:alpha\:]]`: check.Fail, `sudoedit /etc/shado[![\:digit\:]]`: check.Fail, `sudoedit /srv/app/shop[[\:digit\:]].conf`: check.Pass,
		`sudoedit /etc/shado[a[\:alpha\:]]`: check.Fail, "sudoedit /etc/shado[[=w=]]": check.Fail, "sudoedit /etc/shado[[.w.]]": check.Fail,
		"sudoedit /etc//shado?": check.Fail, "sudoedit /etc/./shadow": check.Fail, "sudoedit /etc/nginx/../shadow": check.Fail,
		"sudoedit /etc/postgresql/[0-9][0-9]/main/postgresql.conf": check.Pass, "sudoedit /etc/postgresql/??/main/postgresql.conf": check.Pass,
		"sudoedit /etc/shado[0-9]": check.Pass, "sudoedit /etc/shado[v-x]": check.Fail, "sudoedit /srv/[a/b]/x": check.Fail,
		"sudoedit /srv/*/../app.conf": check.Fail, "sudoedit /etc/?/shadow": check.Fail,
		"/usr/bin/git commit --amend --no-edit": check.Pass, "/usr/bin/git commit --message=x": check.Pass, "/usr/bin/git commit -F /srv/m": check.Pass,
		"/usr/bin/git commit --file /srv/m": check.Pass, "/usr/bin/git commit -C HEAD": check.Pass, "/usr/bin/git rebase -i main": check.Fail,
		"/usr/bin/git config edit": check.Fail, "/usr/bin/git notes add": check.Fail, "/usr/bin/git tag -s v1": check.Fail, "/usr/bin/git tag --annotate v1": check.Fail,
		"sudoedit /srv/app[-_]main.conf": check.Pass, "sudoedit /srv/app[a-z0-9_-].conf": check.Pass, "sudoedit /etc/shado[a-z_-]": check.Fail,
		"sudoedit /etc/a/b/??/??/shadow": check.Fail, "/usr/bin/git tag -a -fm x v1": check.Pass,
		"/usr/bin/git commit -mUpdate": check.Pass, "/usr/bin/git commit -am\"auto\"": check.Pass, "/usr/bin/git commit --dry-run": check.Pass,
		"/usr/bin/git config edit.x": check.Pass, "/usr/bin/git commit -a": check.Fail, "/usr/bin/git commit -tFoo": check.Fail,
		"sudoedit /srv/jail?/etc/passwd": check.Fail, "sudoedit /srv/jail[12]/etc/passwd": check.Pass, "sudoedit /etc/nginx/??/shadow": check.Fail,
		"sudoedit /srv/a.conf /srv/jail?/etc/passwd": check.Fail, "sudoedit /srv/a?/b.conf": check.Pass, "sudoedit /srv/[]a]/x": check.Pass,
		"/usr/bin/git branch --no-contains main": check.Fail, "/usr/bin/git branch --edit-description": check.Fail, "/usr/bin/git config -e": check.Fail,
		"/usr/bin/git --no-pager commit": check.Fail, "/usr/bin/git commit -am x": check.Pass, "/usr/bin/git tag -a v1": check.Fail, "NOEXEC: /usr/bin/git commit": check.Pass, "sudoedit /etc/x[ab": check.Fail,
		"/usr/bin/git branch -vv --all": check.Fail, "/usr/bin/git branch --format=x": check.Fail, "/usr/bin/git tag --format=x": check.Fail,
		"sudoedit /etc/passwd-notes": check.Pass,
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

// apt opens a pager for its lists since 2.9.18 (Debian 13, Ubuntu 25.04).
func TestAptListsInAPager(t *testing.T) {
	for _, c := range []struct {
		version, command string
		want             check.Status
	}{
		{"3.0.3", "/usr/bin/apt list --upgradable", check.Fail},
		{"2.9.18", "/usr/bin/apt show bash", check.Fail},
		{"2.8.3", "/usr/bin/apt list --upgradable", check.Pass},
		{"3.0.3", "/usr/bin/apt -o Pager=0 list --upgradable", check.Pass},
		{"3.0.3", "/usr/bin/apt -o Binary\\:\\:apt\\:\\:Pager=false list", check.Pass},
		{"3.0.3", "/usr/bin/apt -oPager=0 list", check.Pass},
		{"3.0.3", "/usr/bin/apt -t stable list", check.Fail},
		{"3.0.3", "/usr/bin/apt -a list bash", check.Fail},
		{"3.0.3", "/usr/bin/apt -y remove list", check.Pass},
		{"3.0.3", "/usr/bin/apt -o APT\\:\\:Color=0 list", check.Fail},
		{"\nX: ", "/usr/bin/apt list", check.Fail}, // version not found
		{"3.0.3", "/usr/bin/apt-cache policy bash", check.Pass},
		{"3.0.3", "/usr/bin/apt update", check.Pass},
		{"3.0.3", "NOEXEC: /usr/bin/apt list", check.Pass},
		{"", "/usr/bin/apt list", check.Pass}, // no dpkg here
	} {
		f := &sys.Fake{Files: map[string]string{"/etc/sudoers": "deploy ALL=(root) " + c.command + "\n"}}
		if c.version != "" {
			f.Files["/var/lib/dpkg/status"] = "Package: apt-utils\nVersion: 9\n\nPackage: apt\nStatus: install ok installed\nVersion: " + c.version + "\n\nPackage: bash\nVersion: 5\n"
		}
		if r := run(t, "HOST-SUDO-004", f); r.Status != c.want {
			t.Errorf("apt %s, %s: %s %q", c.version, c.command, r.Status, r.Evidence)
		}
	}
}

// A sudo rule that cannot be read may give the group member full rights already.
func TestRootGroupWithUnreadSudoRules(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{
		"/etc/group": "root:x:0:\nlxd:x:6:deploy\n", "/etc/passwd": "root:x:0:0::/root:/bin/sh\ndeploy:x:1000:1000::/home/deploy:/bin/sh\n",
		"/etc/sudoers": "root ALL=(ALL) ALL\n",
	}}
	if r := run(t, "HOST-USR-011", f); r.Status != check.Fail {
		t.Errorf("all rules read: %s", r.Status)
	}
	f.Denied = map[string]bool{"/etc/sudoers": true}
	if r := run(t, "HOST-USR-011", f); r.Status != check.Incomplete || !strings.Contains(strings.Join(r.Evidence, " "), "deploy") {
		t.Errorf("rules not read: %s %q", r.Status, r.Evidence)
	}
}

// closedPaths is a system that refuses some files and folders by name.
type closedPaths struct {
	*sys.Fake
	paths []string
}

func (c closedPaths) refused(p string) bool {
	return slices.ContainsFunc(c.paths, func(x string) bool { return p == x || strings.HasPrefix(p, x+"/") })
}

func (c closedPaths) ReadFile(ctx context.Context, p string) (sys.ReadResult, error) {
	if c.refused(p) {
		return sys.ReadResult{}, fs.ErrPermission
	}
	return c.Fake.ReadFile(ctx, p)
}

func (c closedPaths) Stat(p string) (sys.FileInfo, error) {
	if c.refused(p) {
		return sys.FileInfo{}, fs.ErrPermission
	}
	return c.Fake.Stat(p)
}

func (c closedPaths) Glob(p string) ([]string, error) {
	if c.refused(p) {
		return nil, fs.ErrPermission
	}
	return c.Fake.Glob(p)
}

// Something that was not found is no finding while a place to look is closed.
func TestNotFoundWithAClosedPath(t *testing.T) {
	files := map[string]string{"/etc/profile": "umask 027\n"}
	for id, closed := range map[string]string{
		"HOST-BOOT-006": "/etc/aide", "HOST-UPD-001": "/etc/apt/apt.conf.d", "HOST-LOG-004": "/etc/systemd/journald.conf",
		"HOST-PAM-009": "/etc/profile.d", "HOST-PWD-003": "/etc/security",
	} {
		c := check.Get(id)
		if r := c.Run(t.Context(), &sys.Fake{Files: files}); r[0].Status != check.Fail {
			t.Errorf("%s with nothing closed: %s %s", id, r[0].Status, r[0].Message)
		}
		if r := c.Run(t.Context(), &closedPaths{&sys.Fake{Files: files}, []string{closed}}); r[0].Status != check.Incomplete {
			t.Errorf("%s with %s closed: %s %s", id, closed, r[0].Status, r[0].Message)
		}
	}
}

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
		"$IncludeConfig /etc/rsyslog.d/\n":                                    1,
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
	if got := syslogReceivers("syslog-ng", "source s_net { default-network-drivers(udp-port(5514) tcp-port(5515)); };"); len(got) != 3 || got[514] {
		t.Errorf("default-network-drivers with ports: %v", got)
	} else if _, ok := got[5514]; !ok {
		t.Errorf("default-network-drivers with ports: %v", got)
	}
}

func TestSwitchedOffAptEntry(t *testing.T) {
	const off = "Types: deb\nURIs: http://a.test/\nEnabled: no\nCheck-Valid-Until: no\n"
	for text, want := range map[string]check.Status{off: check.Pass, off + "\nTypes: deb\nURIs: http://b.test/\nCheck-Date: no\n": check.Fail,
		strings.ReplaceAll(off+"\nTypes: deb\nURIs: http://b.test/\nCheck-Date: no\n", "\n", "\r\n"): check.Fail} {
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

func ubuntuHost(t *testing.T, advisories []vulndb.Advisory, status string) *sys.Fake {
	t.Helper()
	b, err := json.Marshal(vulndb.Snapshot{Header: vulndb.Header{Schema: 1, Generated: time.Now().UTC().Format("2006-01-02")}, Advisories: advisories})
	if err != nil {
		t.Fatal(err)
	}
	return &sys.Fake{Files: map[string]string{"/etc/os-release": "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n", collect.LabSnapshotPath: string(b), "/var/lib/dpkg/status": status}}
}

func ubuntuFix(id, severity, pkg, fixed string, pro bool) vulndb.Advisory {
	return vulndb.Advisory{ID: id, Severity: severity, Affected: []vulndb.Affected{{Ecosystem: "Ubuntu:24.04:LTS", Package: pkg, Pro: pro,
		Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}}
}

func TestProOnlyFixIsSaid(t *testing.T) {
	const status = "Package: tomcat9\nStatus: install ok installed\nVersion: 9.0-1\n"
	f := ubuntuHost(t, []vulndb.Advisory{
		ubuntuFix("U-1", "high", "tomcat9", "9.0-1ubuntu0.1~esm2", true), ubuntuFix("U-2", "high", "tomcat9", "9.0-1ubuntu0.1~esm10", true),
		ubuntuFix("U-3", "high", "tomcat9", "9.0-1ubuntu0.1~esm1", true), ubuntuFix("U-4", "low", "tomcat9", "9.0-1ubuntu0.1~esm1", true),
	}, status)
	if rs := runCVE("HOST-CVE-001", f); len(rs) != 1 || !strings.Contains(rs[0].Target, "Ubuntu Pro") || !strings.Contains(rs[0].Evidence[0], "~esm10 has all") {
		t.Errorf("%+v", rs)
	}
	if rs := runCVE("HOST-CVE-004", f); len(rs) != 1 || !strings.Contains(rs[0].Evidence[1], "fixes 1 of them only through its Ubuntu Pro") {
		t.Errorf("%+v", rs)
	}
}

// The packages of an HWE or cloud kernel carry its version in the middle or at
// the end of their name.
func TestOlderKernelOfEveryFlavour(t *testing.T) {
	pkg := func(name, version string) string {
		return "Package: " + name + "\nStatus: install ok installed\nSource: linux-hwe-6.8\nVersion: " + version + "\n\n"
	}
	for _, name := range []string{"linux-image-%s-generic", "linux-image-unsigned-%s-generic", "linux-hwe-6.8-headers-%s", "linux-aws-headers-%s", "linux-cloud-tools-%s-generic", "linux-modules-extra-%s-aws"} {
		at := func(v string) string { return strings.Replace(name, "%s", v, 1) }
		f := ubuntuHost(t, []vulndb.Advisory{ubuntuFix("U-1", "high", "linux-hwe-6.8", "6.8.0-50.1", false), ubuntuFix("U-2", "low", "linux-hwe-6.8", "6.8.0-50.1", false)},
			pkg(at("6.8.0-40"), "6.8.0-40.1")+pkg(at("6.8.0-60"), "6.8.0-60.1"))
		for _, id := range []string{"HOST-CVE-001", "HOST-CVE-004"} {
			if rs := runCVE(id, f); len(rs) != 1 || !strings.Contains(rs[0].Target, "(older version)") {
				t.Errorf("%s %s: %+v", id, name, rs)
			}
		}
	}
}

// liveWalk answers for a missing folder as the real system does.
type liveWalk struct {
	*sys.Fake
	missing string
}

func (l liveWalk) Walk(ctx context.Context, root string, n int) (sys.WalkResult, error) {
	if root == l.missing {
		return sys.WalkResult{}, nil
	}
	return l.Fake.Walk(ctx, root, n)
}

func (l liveWalk) Stat(p string) (sys.FileInfo, error) {
	if p == l.missing {
		return sys.FileInfo{}, fs.ErrNotExist
	}
	return sys.FileInfo{Path: p, IsDir: true, Mode: fs.ModeDir | 0o755}, nil
}

func TestFolderThatDoesNotExist(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{"/etc/passwd": "root:x:0:0::/root:/bin/sh\n", "/etc/group": "root:x:0:\n"},
		Infos: map[string]sys.FileInfo{"/opt/x": {Path: "/opt/x", Mode: 0o755}}}
	for _, id := range []string{"HOST-FS-004", "HOST-FS-014", "HOST-FS-015"} {
		if r := check.Get(id).Run(t.Context(), liveWalk{f, "/var/www"})[0]; r.Status != check.Pass {
			t.Errorf("%s without /var/www: %s %s", id, r.Status, r.Message)
		}
	}
	linked := &sys.Fake{Infos: map[string]sys.FileInfo{"/etc": linkTo("/etc", "/data/etc")}}
	if r := run(t, "HOST-FS-003", linked); r.Status != check.Incomplete {
		t.Errorf("HOST-FS-003 with a linked /etc: %s", r.Status)
	}
}

// A closed home folder beside a sound authorized_keys file is not a Pass, and
// root's keys that could not be read are not a finding.
func TestAuthorizedKeysBehindAClosedFolder(t *testing.T) {
	const root = "/root/.ssh/authorized_keys"
	f := &sys.Fake{
		Files:  map[string]string{"/home/a/.ssh/authorized_keys": "x\n"},
		Infos:  map[string]sys.FileInfo{"/home/a/.ssh/authorized_keys": {Path: "/home/a/.ssh/authorized_keys", Mode: 0o600}, root: {Path: root, Mode: 0o600}},
		Denied: map[string]bool{root: true},
	}
	if r := check.Get("HOST-SSH-013").Run(t.Context(), f); len(r) != 1 || r[0].Status != check.Incomplete {
		t.Errorf("got %+v, want Incomplete", r)
	}
}
