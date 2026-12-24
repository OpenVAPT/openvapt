package host

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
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
