package host

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/sys"
)

func TestHostReadsLabs(t *testing.T) {
	vuln, hard := lab.Vulnerable(), lab.Hardened()
	for id, finding := range map[string]string{
		"HOST-PKG-008": "libssl.so.1.1", "HOST-SEC-002": "/home/deploy/.aws/credentials", "HOST-FS-026": "python3.11: cap_setuid",
		"HOST-SUDO-005": "manage-units", "HOST-SUDO-006": "10-lab.rules", "HOST-SSH-019": "2048 bits", "HOST-SSH-020": "ssh-rsa, 2048 bits",
	} {
		want(t, id, vuln, check.Fail, finding)
		want(t, id, hard, check.Pass, "")
	}
}

func TestStaleProgramEvidence(t *testing.T) {
	f := empty()
	f.Links = map[string]string{"/proc/1/exe": "/sbin/init"}
	f.Files["/proc/1/maps"] = "1-2 r-xp 0 08:01 1 /sbin/init\n"
	want(t, "HOST-PKG-008", f, check.Pass, "None of 1")
	for i := 10; i < 17; i++ {
		f.Links[fmt.Sprintf("/proc/%d/exe", i)] = "/usr/sbin/php-fpm8.2"
		f.Files[fmt.Sprintf("/proc/%d/maps", i)] = "1-2 r-xp 0 08:01 1 /usr/lib/libssl.so.3 (deleted)\n"
	}
	want(t, "HOST-PKG-008", f, check.Fail, "php-fpm8.2 (process 10, 11, 12, 13, 14 and 2 more): /usr/lib/libssl.so.3")
	f = empty()
	f.Links = map[string]string{"/proc/1/exe": "/sbin/init"}
	f.Denied = map[string]bool{"/proc/1/exe": true}
	want(t, "HOST-PKG-008", f, check.Incomplete, "as root")
}

func TestCredentialFilesInHomes(t *testing.T) {
	const passwd = "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\nbob:x:1001:1001::/home/ann/:/bin/sh\nold:x:7:7::/gone:/bin/false\nbad line\nnohome:x:8:8:::/bin/sh\n"
	const file = "/home/ann/.aws/credentials"
	put := func(f *sys.Fake, p string, mode fs.FileMode, uid int) {
		f.Infos[p] = sys.FileInfo{Path: p, Mode: mode, UID: uid}
	}
	link := func(target string) func(*sys.Fake) {
		return func(f *sys.Fake) {
			f.Infos[file] = sys.FileInfo{Path: file, Mode: fs.ModeSymlink | 0o777, Target: &sys.FileInfo{Path: target, Mode: 0o644}}
		}
	}
	for _, c := range []struct {
		name     string
		edit     func(*sys.Fake)
		status   check.Status
		contains string
	}{
		{"no such file", func(*sys.Fake) {}, check.Pass, "0 credential"},
		{"private", func(f *sys.Fake) { put(f, file, 0o600, 1000) }, check.Pass, "1 credential"},
		{"read-only", func(f *sys.Fake) { put(f, file, 0o400, 1000) }, check.Pass, ""},
		{"others may read", func(f *sys.Fake) { put(f, file, 0o604, 1000) }, check.Fail, "0604 " + file},
		{"group may read", func(f *sys.Fake) { put(f, file, 0o640, 1000) }, check.Fail, "0640"},
		{"group may write", func(f *sys.Fake) { put(f, file, 0o620, 1000) }, check.Fail, "0620"},
		{"closed home folder", func(f *sys.Fake) {
			put(f, file, 0o644, 1000)
			f.Infos["/home/ann"] = sys.FileInfo{Path: "/home/ann", Mode: fs.ModeDir | 0o700, IsDir: true}
		}, check.Pass, "only the home folder (0700)"},
		{"owned by root", func(f *sys.Fake) { put(f, file, 0o600, 0) }, check.Pass, ""},
		{"owned by the second account of the folder", func(f *sys.Fake) { put(f, file, 0o600, 1001) }, check.Pass, ""},
		{"owned by a stranger", func(f *sys.Fake) { put(f, file, 0o600, 33) }, check.Fail, "belongs to uid 33"},
		{"history file", func(f *sys.Fake) { put(f, "/root/.mysql_history", 0o644, 0) }, check.Fail, "/root/.mysql_history"},
		{"a folder of that name", func(f *sys.Fake) { put(f, "/home/ann/.history", fs.ModeDir|0o755, 1000) }, check.Pass, ""},
		{"a home that is no folder", func(f *sys.Fake) {
			f.Infos["/home/ann"] = sys.FileInfo{Path: "/dev/null", Mode: fs.ModeDevice | 0o666}
		}, check.Pass, "0 credential"},
		{"link out of the home folder", link("/etc/shared"), check.Pass, "was not followed"},
		{"link inside the home folder", func(f *sys.Fake) {
			link("/home/ann/keys")(f)
			put(f, "/home/ann/keys", 0o644, 1000)
		}, check.Fail, file},
		{"unreadable home folder", func(f *sys.Fake) { f.Denied = map[string]bool{"/home/ann": true} }, check.Incomplete, "/home/ann"},
		{"truncated account list", func(f *sys.Fake) { f.IncompleteFiles["/etc/passwd"] = true }, check.Incomplete, "accounts"},
		{"no account list", func(f *sys.Fake) { delete(f.Files, "/etc/passwd") }, check.Incomplete, "accounts"},
	} {
		f := empty()
		f.Files["/etc/passwd"] = passwd
		for _, d := range []string{"/root", "/home/ann"} {
			f.Infos[d] = sys.FileInfo{Path: d, Mode: fs.ModeDir | 0o755, IsDir: true}
		}
		c.edit(f)
		t.Run(c.name, func(t *testing.T) { want(t, "HOST-SEC-002", f, c.status, c.contains) })
	}
}

// capAttr builds a security.capability attribute from its words.
func capAttr(words ...uint32) []byte {
	var b []byte
	for _, w := range words {
		b = binary.LittleEndian.AppendUint32(b, w)
	}
	return b
}

func TestParseFileCaps(t *testing.T) {
	for _, c := range []struct {
		name  string
		raw   []byte
		ok    bool
		perms string
		ns    bool
	}{
		// The value that setcap cap_net_raw+ep writes, byte for byte.
		{"ping", []byte{1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, true, "net_raw", false},
		{"revision 1", capAttr(0x01000001, 1<<7, 0), true, "setuid", false},
		{"both halves", capAttr(0x02000000, 1<<21, 0, 1<<7, 0), true, "sys_admin bpf", false},
		{"inheritable only", capAttr(0x02000000, 0, 1<<7, 0, 0), true, "", false},
		{"namespace of root", capAttr(0x03000001, 1<<6, 0, 0, 0, 0), true, "setgid", false},
		{"namespace of a user", capAttr(0x03000001, 1<<6, 0, 0, 0, 100000), true, "setgid", true},
		{"newer than the list", capAttr(0x02000001, 0, 0, 1<<31, 0), true, "63", false},
		{"empty", nil, false, "", false},
		{"short", []byte{1, 0, 0}, false, "", false},
		{"cut", capAttr(0x02000001, 1<<7, 0, 0), false, "", false},
		{"too long", capAttr(0x02000001, 1<<7, 0, 0, 0, 0), false, "", false},
		{"unknown revision", capAttr(0x04000001, 1<<7, 0, 0, 0), false, "", false},
	} {
		got, ok := parseFileCaps(c.raw)
		if ok != c.ok || strings.Join(got.Permitted, " ") != c.perms || got.Namespaced != c.ns {
			t.Errorf("%s: got %+v %v", c.name, got, ok)
		}
	}
	if len(capNames) != 41 {
		t.Errorf("%d capability names, want 41", len(capNames))
	}
}

func TestFileCapabilities(t *testing.T) {
	setuid, all := capAttr(0x02000001, 1<<7, 0, 0, 0), capAttr(0x02000001, 0xffffffff, 0, 0x1ff, 0)
	for _, c := range []struct {
		name, path string
		mode       fs.FileMode
		caps       []byte
		status     check.Status
		contains   string
	}{
		{"none", "/usr/bin/true", 0o755, nil, check.Pass, "None of 1"},
		{"ping", "/usr/bin/ping", 0o755, capAttr(0x02000001, 1<<13, 0, 0, 0), check.Pass, "/usr/bin/ping: cap_net_raw"},
		{"python", "/usr/bin/python3.11", 0o755, setuid, check.Fail, "cap_setuid on an interpreter"},
		{"unknown program", "/usr/bin/helper", 0o755, setuid, check.Fail, "/usr/bin/helper: cap_setuid"},
		{"restricted to a group", "/usr/bin/helper", 0o750, setuid, check.Fail, "gid 0: not everybody"},
		{"not effective by itself", "/usr/bin/helper", 0o755, capAttr(0x02000000, 1<<7, 0, 0, 0), check.Fail, "helper"},
		{"newuidmap as shipped", "/usr/bin/newuidmap", 0o755, setuid, check.Pass, ""},
		{"newuidmap in another folder", "/usr/lib/x/newuidmap", 0o755, setuid, check.Fail, "newuidmap"},
		{"newuidmap with everything", "/usr/bin/newuidmap", 0o755, all, check.Fail, "cap_sys_admin"},
		{"sssd helper", "/usr/libexec/sssd/krb5_child", 0o750, capAttr(0x02000000, 1<<2|1<<6|1<<7, 0, 0, 0), check.Pass, ""},
		{"namespace only", "/usr/bin/helper", 0o755, capAttr(0x03000001, 1<<7, 0, 0, 0, 100000), check.Pass, "user namespace"},
		{"not executable", "/usr/lib/data", 0o644, setuid, check.Incomplete, ""}, // nothing executable was found
		{"malformed", "/usr/bin/helper", 0o755, []byte{1, 2, 3}, check.Incomplete, ""},
	} {
		f := empty()
		f.Infos[c.path] = sys.FileInfo{Path: c.path, Mode: c.mode}
		f.Caps = map[string][]byte{c.path: c.caps}
		t.Run(c.name, func(t *testing.T) { want(t, "HOST-FS-026", f, c.status, c.contains) })
	}
	f := empty()
	f.Infos["/usr/bin/a"] = sys.FileInfo{Path: "/usr/bin/a", Mode: 0o755}
	f.Infos["/usr/bin/b"] = sys.FileInfo{Path: "/usr/bin/b", Mode: 0o755}
	f.Denied = map[string]bool{"/usr/bin/a": true}
	want(t, "HOST-FS-026", f, check.Incomplete, "1 program(s)")
	f.Denied = nil
	f.IncompleteWalks["/usr/bin"] = true
	want(t, "HOST-FS-026", f, check.Incomplete, "2 program(s)")
}

// rule wraps the body of a polkit rule.
func rule(body string) string {
	return "polkit.addRule(function(action, subject) {\n" + body + "\n});\n"
}

func TestPolkitRules(t *testing.T) {
	const exec = `action.id == "org.freedesktop.policykit.exec"`
	for _, c := range []struct {
		name, rules string
		status      check.Status
		contains    string
	}{
		{"everything to everyone", rule(`return polkit.Result.YES;`), check.Fail, "any account, org.freedesktop.policykit.exec, "},
		{"one action", rule(`if (` + exec + `) { return polkit.Result.YES; }`), check.Fail, "policykit.exec"},
		{"result as text", rule(`if (` + exec + `) return "yes"`), check.Fail, ""},
		{"group users", rule(`if (` + exec + ` && subject.isInGroup("users")) { return polkit.Result.YES; }`), check.Fail, ""},
		{"group wheel", rule(`if (` + exec + ` && subject.isInGroup("wheel")) { return polkit.Result.YES; }`), check.Pass, ""},
		{"group wheel or anyone", rule(`if (subject.isInGroup("wheel") || ` + exec + `) { return polkit.Result.YES; }`), check.Fail, ""},
		{"not in a group", rule(`if (!subject.isInGroup("wheel")) { return polkit.Result.NO; } return polkit.Result.YES;`), check.Pass, ""},
		{"one user", rule(`if (subject.user == "ann") return polkit.Result.YES;`), check.Pass, ""},
		{"all but one user", rule(`if (subject.user != "ann") return polkit.Result.YES;`), check.Fail, ""},
		{"password asked", rule(`if (` + exec + `) { return polkit.Result.AUTH_ADMIN; }`), check.Pass, ""},
		{"only at the console", rule(`if (` + exec + ` && subject.active && subject.local) return polkit.Result.YES;`), check.Fail, "any account at the console"},
		{"harmless action", rule(`if (action.id.indexOf("org.freedesktop.NetworkManager.") == 0) return polkit.Result.YES;`), check.Pass, ""},
		{"pattern", rule(`if (/^org\.freedesktop\.(systemd1|login1)\./.test(action.id)) return polkit.Result.YES;`), check.Fail, "manage-units"},
		{"match", rule(`if (action.id.match("org.libvirt") || action.id.match(/^org\.libvirt\.unix\.manage$/)) { return polkit.Result.YES; }`), check.Fail, "org.libvirt.unix.manage"},
		{"list of actions", rule(`if (["org.libvirt.unix.manage", 'x'].indexOf(action.id) > -1) return polkit.Result.YES;`), check.Fail, "org.libvirt.unix.manage"},
		{"list that grows", "var ids = [];\nids.push(\"org.libvirt.unix.manage\");\n" + rule(`if (ids.indexOf(action.id) >= 0) return polkit.Result.YES;`), check.Incomplete, "simple rules"},
		{"helper function", "function admin(s) { return s.isInGroup('wheel'); }\n" + rule(`if (admin(subject)) { return polkit.Result.YES; }`), check.Incomplete, "simple rules"},
		{"switch", rule("switch (action.id) {\ncase 'org.libvirt.unix.monitor':\ncase 'org.libvirt.unix.manage':\n return polkit.Result.YES;\ndefault:\n break;\n}"), check.Incomplete, "simple rules"},
		{"arrow function", `polkit.addRule((action, subject) => { if (` + exec + `) { return polkit.Result.YES; } });`, check.Incomplete, "simple rules"},
		{"ternary", rule(`return subject.isInGroup("sudo") ? polkit.Result.YES : polkit.Result.NOT_HANDLED;`), check.Incomplete, "simple rules"},
		{"helper program", rule(`try { polkit.spawn(["/opt/may", subject.user]); return polkit.Result.YES; } catch (e) { return polkit.Result.AUTH_ADMIN; }`), check.Incomplete, "simple rules"},
		{"detail of the request", rule(`if (action.id == "org.freedesktop.systemd1.manage-units" && action.lookup("unit") == "app.service") return polkit.Result.YES;`), check.Incomplete, "simple rules"},
		{"loop", rule("for (var i = 0; i < 3; i++) { if (subject.isInGroup(names[i])) { return polkit.Result.YES; } }"), check.Incomplete, "simple rules"},
		{"loop that grants nothing", rule("for (var i = 0; i < 3; i++) { if (x) { return polkit.Result.NO; } }"), check.Incomplete, "simple rules"},
		{"commented out", "// " + strings.ReplaceAll(rule(`return polkit.Result.YES;`), "\n", "\n// ") + "\n/* " + rule(`return polkit.Result.YES;`) + " */", check.Pass, ""},
		{"admin rule", `polkit.addAdminRule(function(action, subject) { return ["unix-group:wheel"]; });`, check.Pass, ""},
		{"earlier rule decides", rule(`if (`+exec+`) return polkit.Result.AUTH_ADMIN;`) + rule(`if (`+exec+`) return polkit.Result.YES;`), check.Pass, ""},
		{"earlier rule passes on", rule(`if (`+exec+`) return null;`) + rule(`if (`+exec+`) return polkit.Result.YES;`), check.Fail, ""},
		{"no semicolons", rule("var id = action.id\nif (id === \"org.freedesktop.policykit.exec\")\n return polkit.Result.YES"), check.Incomplete, "simple rules"},
		{"return and line end", rule("return\npolkit.Result.YES"), check.Incomplete, "simple rules"},
		{"unknown script that grants", "polkit.addRule(`x` YES", check.Incomplete, "simple rules"},
		{"unknown script that does not grant", "class X { #a = 1 }", check.Incomplete, "simple rules"},
		{"rule from a variable", "polkit.addRule(rules.first); // YES", check.Incomplete, "simple rules"},
		{"endless recursion", "function f(a) { return f(a); }\n" + rule(`if (f(1)) return polkit.Result.YES;`), check.Incomplete, "simple rules"},
		{"deep nesting", rule("return " + strings.Repeat("(", 5000) + "polkit.Result.YES" + strings.Repeat(")", 5000) + ";"), check.Incomplete, "simple rules"},
		// Everyone is granted in each of these. A reader that skips what it does
		// not know would pass them.
		{"grant from a callback", rule("var ok = false; [\"users\"].forEach(function(g) { if (subject.isInGroup(g)) ok = true; }); if (ok) return polkit.Result.YES;"), check.Incomplete, "simple rules"},
		{"rule from a callback", "[1].forEach(function(id) { " + rule("return polkit.Result.YES;") + " });", check.Incomplete, "simple rules"},
		{"rule by another name", `polkit["addRule"](function() { return polkit.Result.YES; });`, check.Incomplete, "simple rules"},
		{"pattern on the user", rule("if (/^[a-z]/.test(subject.user)) return polkit.Result.YES;"), check.Incomplete, "simple rules"},
		{"change in the log call", rule("var ok = false; polkit.log(ok = true); if (ok) return polkit.Result.YES;"), check.Incomplete, "simple rules"},
		{"name used twice", rule("var ok = true; var ok = false; return polkit.Result.NO;"), check.Incomplete, "simple rules"},
		{"negation binds first", rule(`if (!action.id == "x") return polkit.Result.NO; return polkit.Result.YES;`), check.Incomplete, "simple rules"},
		{"call on the next line", rule("var ok = false\n(function() {})()"), check.Incomplete, "simple rules"},
		{"pattern that Go reads differently", rule(`if (/^org\z/.test(action.id)) return polkit.Result.YES;`), check.Incomplete, "simple rules"},
		{"nested switch", rule(strings.Repeat("switch (u) { case u: ; case u: ", 22) + strings.Repeat("}", 22)), check.Incomplete, "simple rules"},
		{"not understood, then a grant", "f();\n" + rule(`return polkit.Result.YES;`), check.Incomplete, "simple rules"},
		{"no parameters", `polkit.addRule(function() { return polkit.Result.YES; });`, check.Fail, ""},
		{"no semicolon", rule("var ok = subject.local\nif (ok)\n return polkit.Result.YES"), check.Fail, "at the console"},
		{"empty return", rule("return\n"), check.Pass, ""},
		{"log and else", rule(`polkit.log("x " + action.id); if (` + exec + `) { if (subject.local) return 'yes'; else return 'auth_admin'; } return undefined;`), check.Fail, "at the console"},
		{"state compared", rule(`if (` + exec + ` && subject.active == true && subject.isInGroup("wheel") !== false) return polkit.Result.YES;`), check.Pass, ""},
		{"unit of a service", rule(`if (subject.system_unit == "a.service") return polkit.Result.YES;`), check.Pass, ""},
		{"value kept", rule(`var x = (action.id.indexOf('org.libvirt.') === 0 || action.id === 'y'); if (!x) return; return polkit.Result.YES;`), check.Fail, "org.libvirt.unix.manage"},
		{"table of defaults", rule(strings.Replace(defaultPrivsRule, "{}", "{ 'org.libvirt.unix.manage': [ 'no', 'no', 'yes' ], 'x': [ 'yes', 'yes', 'yes' ], }", 1)), check.Fail, "at the console, org.libvirt.unix.manage"},
		{"harmless table", rule(strings.Replace(defaultPrivsRule, "{}", "{ 'x': [ 'yes', 'yes', 'yes' ] }", 1)), check.Pass, ""},
		{"table with a change", rule(strings.Replace(defaultPrivsRule, "i = 1", "return null", 1)), check.Incomplete, "simple rules"},
		{"log that is no script", rule(`polkit.log("a" action.id);`), check.Incomplete, "simple rules"},
		{"comment that ends early", "// note\r" + rule(`return polkit.Result.YES;`), check.Incomplete, "simple rules"},
		{"comment that ends at a line separator", "// note\u2028" + rule(`return polkit.Result.YES;`), check.Incomplete, "simple rules"},
		{"Windows line ends", "// note\r\n" + rule("return polkit.Result.YES;\r"+"\n"), check.Fail, ""},
		{"rule inside an admin rule", "polkit.addAdminRule((polkit.addRule(function(){return 'yes';}), function(){return ['unix-group:wheel'];}));", check.Incomplete, "simple rules"},
		{"broken admin rule", "polkit.addAdminRule(function(a, s) { return ['unix-group:wheel' 'x']; });" + rule(`return polkit.Result.NO;`), check.Incomplete, "simple rules"},
		{"admin rule with a condition", "polkit.addAdminRule(function(a, s) { if (a.id == 'x') { return ['unix-group:ops', 'unix-user:ann']; } return []; });", check.Pass, ""},
		{"one wide group refused", rule(`if (subject.isInGroup("www-data")) return polkit.Result.NO; if (` + exec + `) return polkit.Result.YES;`), check.Fail, "any account, org"},
		{"all but one wide group", rule(`if (!subject.isInGroup("www-data")) return polkit.Result.YES;`), check.Fail, ""},
		{"one wide group", rule(`if (subject.isInGroup("Domain Users")) return polkit.Result.YES;`), check.Fail, "in the group domain users"},
		{"over the network only", rule(`if (` + exec + ` && subject.active && !subject.local) return polkit.Result.YES;`), check.Fail, "over the network"},
		{"in the background only", rule(`if (` + exec + ` && !subject.active && subject.local) return polkit.Result.YES;`), check.Fail, "in the background"},
		{"flag inside a pattern", rule(`if (/(?i)exec/.test(action.id)) return polkit.Result.NO;`), check.Incomplete, "simple rules"},
		{"flag after a pattern", rule(`if (/EXEC$/i.test(action.id)) return polkit.Result.YES;`), check.Fail, ""},
		{"pattern that only Go accepts", rule(`if (/^*org/.test(action.id)) return polkit.Result.NO;`), check.Incomplete, "simple rules"},
		{"bytes that are no text", "// f\xfcr\n" + rule(`return polkit.Result.NO;`), check.Incomplete, "simple rules"},
		{"reserved word as a name", rule(`var new = true; if (new) return polkit.Result.NO;`), check.Incomplete, "simple rules"},
		{"name that changes a result", rule(`var undefined = true; return undefined;`), check.Incomplete, "simple rules"},
		{"octal number", rule(`if (action.id.indexOf("exec") == 032) return polkit.Result.YES;`), check.Incomplete, "simple rules"},
		{"empty", "", check.Pass, ""},
	} {
		f := empty()
		for _, d := range []string{polkitEtc, polkitEtc + "/rules.d"} {
			f.Infos[d] = sys.FileInfo{Path: d, Mode: fs.ModeDir | 0o755, IsDir: true}
		}
		f.Files[polkitEtc+"/rules.d/50-test.rules"] = c.rules
		t.Run(c.name, func(t *testing.T) { want(t, "HOST-SUDO-005", f, c.status, c.contains) })
	}
}

func TestPolkitFilesAndOrder(t *testing.T) {
	yes, no := rule(`return polkit.Result.YES;`), rule(`return polkit.Result.AUTH_ADMIN;`)
	const pkla = "[Everyone]\nIdentity=unix-user:*\nAction=org.freedesktop.systemd1.*;org.libvirt.unix.manage\nResultAny=yes\nResultActive=yes\n"
	compat := rule(strings.NewReplacer("/pkla", "/usr/bin/pkla", "return null", "\nreturn null").Replace(pklaHelperRule))
	oldPolkit := func(f *sys.Fake) {
		f.Infos[polkitEtc+"/localauthority.conf.d"] = sys.FileInfo{Path: polkitEtc + "/localauthority.conf.d", Mode: fs.ModeDir | 0o755, IsDir: true}
	}
	etc, share, local := polkitEtc+"/rules.d/", polkitShare+"/rules.d/", polkitPkla+"/50-local.d/"
	for _, c := range []struct {
		name     string
		files    map[string]string
		edit     func(*sys.Fake)
		status   check.Status
		contains string
	}{
		{"file name decides before the folder", map[string]string{share + "10-a.rules": no, etc + "20-a.rules": yes}, nil, check.Pass, ""},
		{"etc comes first for one name", map[string]string{share + "10-a.rules": no, etc + "10-a.rules": yes}, nil, check.Fail, etc + "10-a.rules"},
		{"other file types", map[string]string{etc + "10-a.rules.bak": yes}, nil, check.Pass, ""},
		{"pkla with the helper", map[string]string{etc + pklaCompat: compat, local + "a.pkla": pkla}, nil, check.Fail, "manage-units"},
		{"pkla that an earlier rule overrides", map[string]string{etc + "10-a.rules": no, etc + pklaCompat: compat, local + "a.pkla": pkla}, nil, check.Pass, ""},
		{"pkla on an old polkit", map[string]string{local + "a.pkla": pkla}, nil, check.Fail, polkitPkla},
		{"pkla without the helper", map[string]string{share + polkitDefault: "", local + "a.pkla": pkla}, nil, check.Pass, "are not used"},
		{"pkla and an unknown version", map[string]string{etc + "10-a.rules": "", local + "a.pkla": pkla}, nil, check.Incomplete, "not clear"},
		{"pkla on an old polkit with rules of packages", map[string]string{etc + "60-libvirt.rules": no, local + "a.pkla": pkla}, oldPolkit, check.Fail, polkitPkla},
		{"rules on an old polkit", map[string]string{etc + "10-a.rules": yes}, oldPolkit, check.Pass, "have no effect"},
		{"old polkit and a default rule that somebody made", map[string]string{etc + polkitDefault: "", local + "a.pkla": pkla}, oldPolkit, check.Incomplete, "not clear"},
		{"default rule in etc", map[string]string{etc + polkitDefault: "", local + "a.pkla": pkla}, nil, check.Pass, "are not used"},
		{"rule that polkitd may not read", map[string]string{etc + "10-a.rules": no, etc + "20-a.rules": yes}, func(f *sys.Fake) {
			f.Infos[etc+"10-a.rules"] = sys.FileInfo{Path: etc + "10-a.rules", Mode: 0o600}
		}, check.Incomplete, "polkitd"},
		{"folder that polkitd may not enter", map[string]string{etc + "10-a.rules": no, share + "20-a.rules": yes}, func(f *sys.Fake) {
			f.Infos[polkitEtc+"/rules.d"] = sys.FileInfo{Path: polkitEtc + "/rules.d", Mode: fs.ModeDir | 0o700, IsDir: true}
		}, check.Incomplete, "polkitd"},
		{"folder of polkitd", map[string]string{etc + "10-a.rules": yes, "/etc/passwd": "polkitd:x:990:991::/:/sbin/nologin\n"}, func(f *sys.Fake) {
			f.Infos[polkitEtc+"/rules.d"] = sys.FileInfo{Path: polkitEtc + "/rules.d", Mode: fs.ModeDir | 0o700, UID: 990, IsDir: true}
		}, check.Fail, etc + "10-a.rules"},
		{"pkla that the helper may not read", map[string]string{etc + pklaCompat: compat, local + "a.pkla": strings.ReplaceAll(pkla, "=yes", "=no"), etc + "60-a.rules": yes}, func(f *sys.Fake) {
			f.Infos[local+"a.pkla"] = sys.FileInfo{Path: local + "a.pkla", Mode: 0o600}
		}, check.Incomplete, local + "a.pkla"},
		{"helper under another name", map[string]string{etc + "48-p.rules": compat, local + "a.pkla": pkla, local + "b.pkla": ""}, func(f *sys.Fake) {
			f.Infos[local+"b.pkla"] = sys.FileInfo{Path: local + "b.pkla", Mode: 0o600}
		}, check.Incomplete, local + "b.pkla"},
		{"helper that returns nothing", map[string]string{etc + pklaCompat: strings.Replace(compat, "return res", "return\nres", 1)}, nil, check.Incomplete, pklaCompat},
		{"old polkit, a default rule that somebody made and a grant", map[string]string{etc + polkitDefault: "", etc + "60-a.rules": yes}, oldPolkit, check.Incomplete, "not clear"},
		{"pkla action in another case", map[string]string{local + "a.pkla": pkla + strings.ReplaceAll(strings.Replace(pkla, "systemd1", "SystemD1", 1), "=yes", "=no")}, nil, check.Fail, "manage-units"},
		{"rule that polkitd reads through its group", map[string]string{etc + "10-a.rules": no, etc + "20-a.rules": yes, "/etc/passwd": "polkitd:x:990:991::/:/sbin/nologin\n"}, func(f *sys.Fake) {
			f.Infos[etc+"10-a.rules"] = sys.FileInfo{Path: etc + "10-a.rules", Mode: 0o640, GID: 991}
		}, check.Pass, ""},
		{"pkla group in capitals", map[string]string{local + "a.pkla": strings.Replace(pkla, "unix-user:*", "unix-group:Domain Users", 1)}, nil, check.Fail, ""},
		{"pkla that refuses one wide group", map[string]string{local + "a.pkla": strings.Replace(pkla, "unix-user:*", "unix-group:users", 1) + strings.ReplaceAll(strings.Replace(pkla, "unix-user:*", "unix-group:www-data", 1), "=yes", "=no")}, nil, check.Fail, "group users"},
		{"pkla for the background", map[string]string{local + "a.pkla": "[a]\nIdentity=unix-user:*\nAction=*\nResultInactive=yes\n"}, nil, check.Fail, "in the background"},
		{"shipped helper", map[string]string{etc + pklaCompat: "polkit.addAdminRule(function(action, subject) {" + strings.NewReplacer("/pkla", "/usr/bin/pkla", "return null", "\nreturn null").Replace(pklaAdminRule) + "});\n" + compat}, nil, check.Pass, ""},
		{"folder left over from an old polkit", map[string]string{share + polkitDefault: "", etc + "10-a.rules": yes, local + "a.pkla": pkla}, oldPolkit, check.Fail, etc + "10-a.rules"},
		{"helper that also grants", map[string]string{etc + pklaCompat: strings.Replace(compat, "return null", "return 'yes'", 1)}, nil, check.Incomplete, pklaCompat},
		{"pkla for a small group", map[string]string{local + "a.pkla": strings.Replace(pkla, "unix-user:*", "unix-group:wheel;unix-user:ann", 1)}, nil, check.Pass, ""},
		{"pkla for a wide group", map[string]string{local + "a.pkla": strings.Replace(pkla, "unix-user:*", "unix-group:www-data", 1)}, nil, check.Fail, ""},
		{"pkla with a password", map[string]string{local + "a.pkla": strings.ReplaceAll(pkla, "=yes", "=auth_admin")}, nil, check.Pass, ""},
		{"pkla at the console", map[string]string{local + "a.pkla": strings.Replace(pkla, "ResultAny=yes", "ResultAny=no", 1)}, nil, check.Fail, "at the console"},
		{"pkla where the last entry wins", map[string]string{local + "a.pkla": pkla, local + "b.pkla": strings.ReplaceAll(pkla, "=yes", "=no")}, nil, check.Pass, ""},
		{"pkla with only the helper", map[string]string{etc + pklaCompat: compat}, nil, check.Pass, ""},
		{"unreadable rule", map[string]string{etc + "10-a.rules": no}, func(f *sys.Fake) { f.Denied = map[string]bool{etc + "10-a.rules": true} }, check.Incomplete, "could not be read"},
		{"truncated rule", map[string]string{etc + "10-a.rules": no}, func(f *sys.Fake) { f.IncompleteFiles[etc+"10-a.rules"] = true }, check.Incomplete, "could not be read"},
		{"unreadable folder", nil, func(f *sys.Fake) { f.IncompleteWalks[polkitEtc+"/rules.d"] = true }, check.Incomplete, polkitEtc + "/rules.d"},
		{"not installed", nil, func(f *sys.Fake) { clear(f.Infos) }, check.Skip, ""},
	} {
		f := empty()
		for _, d := range []string{polkitEtc, polkitEtc + "/rules.d", polkitShare, polkitShare + "/rules.d", polkitPkla} {
			f.Infos[d] = sys.FileInfo{Path: d, Mode: fs.ModeDir | 0o755, IsDir: true}
		}
		for p, text := range c.files {
			f.Files[p] = text
		}
		if c.edit != nil {
			c.edit(f)
		}
		t.Run(c.name, func(t *testing.T) { want(t, "HOST-SUDO-005", f, c.status, c.contains) })
	}
}

func TestPolkitPermissions(t *testing.T) {
	const rules, file = polkitEtc + "/rules.d", polkitEtc + "/rules.d/10-a.rules"
	set := func(p string, mode fs.FileMode, uid int) func(*sys.Fake) {
		return func(f *sys.Fake) {
			f.Infos[p] = sys.FileInfo{Path: p, Mode: mode, UID: uid, IsDir: mode.IsDir()}
		}
	}
	for _, c := range []struct {
		name     string
		edit     func(*sys.Fake)
		status   check.Status
		contains string
	}{
		{"root owns all", func(*sys.Fake) {}, check.Pass, "3 polkit"},
		{"polkitd owns the folder", set(rules, fs.ModeDir|0o700, 998), check.Pass, ""},
		{"polkitd is unknown", func(f *sys.Fake) { set(rules, fs.ModeDir|0o700, 998)(f); delete(f.Files, "/etc/passwd") }, check.Incomplete, "uid 998"},
		{"folder of a user", set(rules, fs.ModeDir|0o755, 1000), check.Fail, "uid=1000"},
		{"folder open to a group", set(rules, fs.ModeDir|0o775, 0), check.Fail, "0775"},
		{"file open to others", set(file, 0o646, 0), check.Fail, file},
		{"file of a user", set(file, 0o644, 1000), check.Fail, "uid=1000"},
		{"folder not listed", func(f *sys.Fake) { f.IncompleteWalks[rules] = true }, check.Incomplete, rules},
		{"not installed", func(f *sys.Fake) { clear(f.Infos) }, check.Skip, ""},
	} {
		f := empty()
		f.Files["/etc/passwd"] = "root:x:0:0::/root:/bin/sh\npolkitd:x:998:998::/:/usr/sbin/nologin\n"
		f.Files[file] = ""
		set(polkitEtc, fs.ModeDir|0o755, 0)(f)
		set(rules, fs.ModeDir|0o755, 0)(f)
		set(file, 0o644, 0)(f)
		c.edit(f)
		t.Run(c.name, func(t *testing.T) { want(t, "HOST-SUDO-006", f, c.status, c.contains) })
	}
}

func sshdSays(f *sys.Fake, lines string) {
	f.Commands["sshd -T"] = "permitrootlogin no\n" + lines
}

func TestSSHModuli(t *testing.T) {
	const gex, line = "kexalgorithms curve25519-sha256,diffie-hellman-group-exchange-sha256\n", "20260101000000 2 6 100 %d 2 F00D\n"
	short, long := fmt.Sprintf(line, 2047), "# comment\n"+fmt.Sprintf(line, 3071)+fmt.Sprintf(line, 8191)
	for _, c := range []struct {
		name, sshd, moduli string
		status             check.Status
		contains           string
	}{
		{"short primes", gex, long + short + short, check.Fail, "2 prime(s) of 2048 bits"},
		{"long primes", gex, long, check.Pass, "1 prime(s) of 3072 bits"},
		{"method not offered", "kexalgorithms curve25519-sha256,diffie-hellman-group16-sha512\n", short, check.Pass, "not used"},
		{"methods unknown", "", short, check.Incomplete, "as root"},
		{"methods unknown, long primes", "", long, check.Pass, ""},
		{"no file", gex, "-", check.Pass, "built-in"},
		{"empty file", gex, "", check.Incomplete, ""},
		{"odd line", gex, long + "2047\n", check.Incomplete, "1 line(s)"},
		{"odd line and short primes", gex, short + "x x x x x x x\n", check.Fail, ""},
		{"another file", gex + "modulifile /srv/moduli\n", long, check.Incomplete, "/srv/moduli"},
	} {
		f := empty()
		sshdSays(f, c.sshd)
		if c.moduli != "-" {
			f.Files[moduliFile] = c.moduli
		}
		t.Run(c.name, func(t *testing.T) { want(t, "HOST-SSH-019", f, c.status, c.contains) })
	}
	f := empty()
	sshdSays(f, gex)
	f.Files[moduliFile] = long
	f.IncompleteFiles[moduliFile] = true
	want(t, "HOST-SSH-019", f, check.Incomplete, "")
	want(t, "HOST-SSH-019", empty(), check.Skip, "")
}

func TestSSHHostKeys(t *testing.T) {
	part := func(b []byte, p ...byte) []byte {
		return append(binary.BigEndian.AppendUint32(b, uint32(len(p))), p...)
	}
	key := func(algo string, bits int) string {
		b := part(nil, []byte(algo)...)
		if algo == "ssh-rsa" {
			b = part(b, 1, 0, 1)
			b = part(b, append([]byte{0, 0x80}, make([]byte, bits/8-1)...)...)
		}
		return algo + " " + base64.StdEncoding.EncodeToString(b) + " root@host\n"
	}
	const rsa = "/etc/ssh/ssh_host_rsa_key.pub"
	const named = "hostkey /etc/ssh/ssh_host_rsa_key\n"
	const used = named + "hostkeyalgorithms ssh-rsa,ssh-dss\n"
	for _, c := range []struct {
		name, sshd, text string
		status           check.Status
		contains         string
	}{
		{"RSA 2048", used, key("ssh-rsa", 2048), check.Fail, "ssh-rsa, 2048 bits"},
		{"RSA 3072", "", key("ssh-rsa", 3072), check.Pass, "3072 bits"},
		{"Ed25519", "", key("ssh-ed25519", 0), check.Pass, "ssh-ed25519"},
		{"DSA", used, key("ssh-dss", 0), check.Fail, "ssh-dss"},
		{"RSA offered with SHA-2", named + "hostkeyalgorithms ssh-ed25519,rsa-sha2-512\n", key("ssh-rsa", 2048), check.Fail, ""},
		{"RSA not offered", named + "hostkeyalgorithms ssh-ed25519\n", key("ssh-rsa", 2048), check.Pass, "not offered"},
		{"DSA not offered", named + "hostkeyalgorithms ssh-ed25519,rsa-sha2-512\n", key("ssh-dss", 0), check.Pass, "not offered"},
		{"list that adds", named + "hostkeyalgorithms +ssh-rsa\n", key("ssh-rsa", 1024), check.Incomplete, "1024 bits"},
		{"settings unknown", "", key("ssh-rsa", 2048), check.Incomplete, "could not be seen"},
		{"left-over key", "hostkey /etc/ssh/ssh_host_ed25519_key\nhostkeyalgorithms ssh-rsa\n", key("ssh-rsa", 2048), check.Pass, "not used"},
		{"second of two keys", "hostkey /etc/ssh/ssh_host_ed25519_key\n" + used, key("ssh-rsa", 2048), check.Fail, ""},
		{"named by its public half", strings.Replace(used, "_key", "_key.pub", 1), key("ssh-rsa", 2048), check.Fail, ""},
		{"key in another place", "hostkey /srv/Keys/host_rsa\n" + used, key("ssh-rsa", 3072), check.Incomplete, "/srv/Keys/host_rsa"},
		{"empty file", "", "", check.Incomplete, rsa},
		{"not base64", "", "ssh-rsa ???? x\n", check.Incomplete, rsa},
		{"cut", "", "ssh-rsa " + key("ssh-rsa", 2048)[8:60] + "\n", check.Incomplete, rsa},
		{"another type inside", "", "ssh-ed25519" + key("ssh-rsa", 2048)[7:], check.Incomplete, rsa},
		{"length beyond the end", "", "ssh-rsa " + base64.StdEncoding.EncodeToString([]byte{255, 255, 255, 255, 1}), check.Incomplete, rsa},
	} {
		f := empty()
		sshdSays(f, c.sshd)
		f.Files[rsa] = c.text
		t.Run(c.name, func(t *testing.T) { want(t, "HOST-SSH-020", f, c.status, c.contains) })
	}
	want(t, "HOST-SSH-020", empty(), check.Skip, "")
	alone := empty()
	alone.Files["/etc/ssh/sshd_config"] = "HostKey /etc/ssh/ssh_host_rsa_key\n"
	alone.Files["/etc/ssh/ssh_host_rsa_key"] = "x"
	alone.Denied = map[string]bool{"/etc/ssh/ssh_host_rsa_key": true}
	want(t, "HOST-SSH-020", alone, check.Incomplete, "no public half")
	// Without root a hidden part can name the key again.
	hidden := empty()
	hidden.Files["/etc/ssh/sshd_config"] = "Include /etc/ssh/sshd_config.d/*.conf\nHostKey /etc/ssh/ssh_host_ed25519_key\n"
	hidden.Files["/etc/ssh/sshd_config.d/a.conf"] = "HostKey /etc/ssh/ssh_host_rsa_key\n"
	hidden.Denied = map[string]bool{"/etc/ssh/sshd_config.d/a.conf": true}
	hidden.Files[rsa] = key("ssh-rsa", 2048)
	want(t, "HOST-SSH-020", hidden, check.Incomplete, "2048 bits")
	// A private key is never opened, and one without its public half is named.
	f := empty()
	f.Files["/etc/ssh/ssh_host_rsa_key"] = "x"
	f.Denied = map[string]bool{"/etc/ssh/ssh_host_rsa_key": true}
	sshdSays(f, used)
	want(t, "HOST-SSH-020", f, check.Incomplete, "no public half")
}
