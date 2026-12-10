package host

import (
	"context"
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func link(f *sys.Fake, p, target string, mode fs.FileMode, uid int) {
	if _, ok := f.Files[p]; !ok {
		f.Files[p] = "" // the link exists as a path even when it holds no content
	}
	f.Infos[p] = sys.FileInfo{Path: p, Mode: fs.ModeSymlink | 0o777, Target: &sys.FileInfo{Path: target, Mode: mode, UID: uid, IsDir: mode.IsDir()}}
}

// B1: a symbolic link's own 0777 mode and a device node's 0666 mode are
// never judged; the link target is.
func TestSymlinksAndDevicesAreNotJudged(t *testing.T) {
	f := empty()
	link(f, "/bin", "/usr/bin", fs.ModeDir|0o755, 0)
	if st, ok := statEffective(f, "/bin"); !ok || st.Path != "/usr/bin" || st.Mode.Perm() != 0o755 {
		t.Errorf("statEffective(/bin) = %+v, %v", st, ok)
	}
	f.Infos["/broken"] = sys.FileInfo{Path: "/broken", Mode: fs.ModeSymlink | 0o777}
	if _, ok := statEffective(f, "/broken"); ok {
		t.Error("a broken link must not resolve")
	}
	wwd := func(p string) bool { st, ok := statEffective(f, p); return ok && worldWritableDir(st) }
	if wwd("/bin") {
		t.Error("/bin is a link to a 0755 folder and must not count as world-writable")
	}
	link(f, "/open", "/srv/open", fs.ModeDir|0o777, 0)
	if !wwd("/open") {
		t.Error("a link to a world-writable folder must count")
	}

	// A unit linked in from outside the unit folders (systemctl link) is
	// judged by the file it points to, never by the link's own 0777.
	unit := func(unitMode, scriptMode fs.FileMode) *sys.Fake {
		u := empty()
		u.Files["/etc/systemd/system/app.service"] = "[Service]\nExecStart=/usr/bin/python3 /opt/app/run.py\nUser=app\n"
		link(u, "/etc/systemd/system/app.service", "/opt/app/app.service", unitMode, 0)
		link(u, "/usr/bin/python3", "/usr/bin/python3.12", 0o755, 0)
		u.Infos["/opt/app/run.py"] = sys.FileInfo{Path: "/opt/app/run.py", Mode: scriptMode}
		u.Infos["/opt/app"] = sys.FileInfo{Path: "/opt/app", Mode: fs.ModeDir | 0o755, IsDir: true}
		return u
	}
	for _, id := range []string{"HOST-SYSD-003", "HOST-SYSD-004"} {
		if r := run(t, id, unit(0o644, 0o644)); r.Status != check.Pass {
			t.Errorf("%s: link to a protected file should pass: %s %s %v", id, r.Status, r.Message, r.Evidence)
		}
	}
	// The link target is writable by others: that is the finding.
	want(t, "HOST-SYSD-003", unit(0o666, 0o644), check.Fail, "app.service")
	// The interpreter is fine but the script it runs can be changed.
	want(t, "HOST-SYSD-004", unit(0o644, 0o666), check.Fail, "/opt/app/run.py")
}

func TestScriptArgument(t *testing.T) {
	for in, wantArg := range map[string]string{
		"/usr/bin/python3 /opt/app/run.py --port 80": "/opt/app/run.py",
		"/bin/sh -c /opt/x.sh":                       "",
		"/usr/bin/java -Xmx1g -jar /opt/app/app.jar": "/opt/app/app.jar",
		"/usr/bin/python3 -m http.server":            "",
		"/usr/bin/env node /srv/app/server.js":       "/srv/app/server.js",
	} {
		if got := scriptArgument(strings.Fields(in)); got != wantArg {
			t.Errorf("scriptArgument(%q) = %q, want %q", in, got, wantArg)
		}
	}
	if !isInterpreter("/usr/bin/python3.12") || isInterpreter("/usr/sbin/nginx") {
		t.Error("isInterpreter misjudged a versioned interpreter or a daemon")
	}
}

func TestCronRedirectionTargetsAreNotPrograms(t *testing.T) {
	got := cronTargets("/usr/local/bin/job.sh --quiet > /dev/null 2>> /var/log/job.log")
	if !reflect.DeepEqual(got, []string{"/usr/local/bin/job.sh"}) {
		t.Errorf("cronTargets = %v", got)
	}
	if got := cronTargets("/opt/a.sh 2>/dev/null < /etc/job.in"); !reflect.DeepEqual(got, []string{"/opt/a.sh"}) {
		t.Errorf("cronTargets = %v", got)
	}
	f := hygieneFake()
	f.Files["/etc/crontab"] = "* * * * * root /usr/local/bin/job.sh > /dev/null 2>&1\n"
	f.Infos["/usr/local/bin/job.sh"] = sys.FileInfo{Path: "/usr/local/bin/job.sh", Mode: 0o755}
	f.Infos["/usr/local/bin"] = sys.FileInfo{Path: "/usr/local/bin", Mode: fs.ModeDir | 0o755, IsDir: true}
	f.Infos["/dev/null"] = sys.FileInfo{Path: "/dev/null", Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666}
	f.Infos["/dev"] = sys.FileInfo{Path: "/dev", Mode: fs.ModeDir | 0o755, IsDir: true}
	if r := run(t, "HOST-CRON-001", f); r.Status == check.Fail {
		t.Errorf("/dev/null as a redirection target must not fail: %s %v", r.Message, r.Evidence)
	}
}

// B2: the RHEL family keeps the hash in user.cfg and grub.cfg only names a
// variable; the password counts only when user.cfg really sets it.
func TestGrubPasswordRHELLayout(t *testing.T) {
	const rhelCfg = "### BEGIN /etc/grub.d/01_users ###\nif [ -f ${prefix}/user.cfg ]; then\n  source ${prefix}/user.cfg\n  if [ -n \"${GRUB2_PASSWORD}\" ]; then\n    set superusers=\"root\"\n    export superusers\n    password_pbkdf2 root ${GRUB2_PASSWORD}\n  fi\nfi\n### END /etc/grub.d/01_users ###\n"
	const template = "cat << EOF\nif [ -f \\${prefix}/user.cfg ]; then\n  source \\${prefix}/user.cfg\n  if [ -n \"\\${GRUB2_PASSWORD}\" ]; then\n    set superusers=\"root\"\n    export superusers\n    password_pbkdf2 root \\${GRUB2_PASSWORD}\n  fi\nfi\nEOF\n"
	f := empty()
	f.Files["/boot/grub2/grub.cfg"] = rhelCfg
	f.Files["/etc/grub.d/01_users"] = template
	want(t, "HOST-BOOT-001", f, check.Fail, "")
	f.Files["/boot/grub2/user.cfg"] = "# no password yet\n"
	want(t, "HOST-BOOT-001", f, check.Fail, "")
	f.Files["/boot/grub2/user.cfg"] = "GRUB2_PASSWORD=grub.pbkdf2.sha512.10000.ABCDEF.012345\n"
	r := run(t, "HOST-BOOT-001", f)
	if r.Status != check.Pass {
		t.Errorf("user.cfg with a hash should pass, got %s %s %v", r.Status, r.Message, r.Evidence)
	}
	if strings.Contains(r.Message+strings.Join(r.Evidence, " "), "ABCDEF") {
		t.Error("the password hash leaked into the result")
	}
	// The template alone says nothing about what the machine boots with.
	g := empty()
	g.Files["/etc/grub.d/01_users"] = template
	if r := run(t, "HOST-BOOT-001", g); r.Status == check.Pass {
		t.Errorf("a template with no generated grub.cfg must not pass: %s", r.Message)
	}
	// Debian layout: the hash is written into grub.cfg.
	d := empty()
	d.Files["/boot/grub/grub.cfg"] = "set superusers=\"admin\"\npassword_pbkdf2 admin grub.pbkdf2.sha512.10000.AA.BB\n"
	want(t, "HOST-BOOT-001", d, check.Pass, "")
}

// M1 and M8: SSH judgements.
func TestSSHReviewFixes(t *testing.T) {
	sshd := func(out string) *sys.Fake {
		return &sys.Fake{Files: map[string]string{}, Infos: map[string]sys.FileInfo{}, Commands: map[string]string{"sshd -T": out}}
	}
	const strong = "permitrootlogin no\nciphers aes256-gcm@openssh.com\nkexalgorithms curve25519-sha256\nhostkeyalgorithms ssh-ed25519\n"
	want(t, "HOST-SSH-004", sshd(strong+"macs hmac-sha2-512-etm@openssh.com\n"), check.Pass, "")
	want(t, "HOST-SSH-004", sshd(strong+"macs hmac-sha2-512-etm@openssh.com,hmac-sha1\n"), check.Fail, "hmac-sha1")
	want(t, "HOST-SSH-004", sshd(strong+"macs umac-64-etm@openssh.com\n"), check.Fail, "umac-64")
	want(t, "HOST-SSH-004", sshd(strong+"macs hmac-sha2-256\npubkeyacceptedalgorithms ssh-ed25519,ssh-rsa\n"), check.Fail, "ssh-rsa")
	want(t, "HOST-SSH-004", sshd(strong+"macs hmac-sha2-256\ncasignaturealgorithms ssh-rsa\n"), check.Fail, "ssh-rsa")

	const auth = "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\nmaxauthtries 3\npermitemptypasswords no\nhostbasedauthentication no\nignorerhosts yes\npermituserenvironment no\n"
	want(t, "HOST-SSH-008", sshd(auth+"logingracetime 0\n"), check.Fail, "no time limit")
	want(t, "HOST-SSH-008", sshd(auth+"logingracetime 2m\n"), check.Fail, "logingracetime")
	if r := run(t, "HOST-SSH-008", sshd(auth+"logingracetime 1m\n")); r.Status != check.Pass {
		t.Errorf("logingracetime 1m should pass, got %s %s %v", r.Status, r.Message, r.Evidence)
	}

	const fwd = "permitrootlogin no\nallowtcpforwarding yes\nallowagentforwarding yes\nx11forwarding yes\npermittunnel no\ngatewayports no\nallowstreamlocalforwarding yes\n"
	want(t, "HOST-SSH-007", sshd(fwd), check.Fail, "")
	want(t, "HOST-SSH-007", sshd(fwd+"disableforwarding yes\n"), check.Pass, "")
	want(t, "HOST-SSH-007", sshd(strings.Replace(fwd, "permittunnel no", "permittunnel yes", 1)+"disableforwarding yes\n"), check.Fail, "permittunnel")
	want(t, "HOST-SSH-005", sshd("permitrootlogin no\nx11forwarding yes\ndisableforwarding yes\n"), check.Pass, "")
	if !sshForwardingDisabled(map[string]string{"disableforwarding": "yes"}) || sshForwardingDisabled(map[string]string{"disableforwarding": "yes", "match:disableforwarding": "no"}) {
		t.Error("sshForwardingDisabled must honour a Match block that turns forwarding back on")
	}

	// Read from the files (no sshd -T): an unset KbdInteractiveAuthentication
	// is yes, so passwords are still accepted through it.
	file := &sys.Fake{Files: map[string]string{"/etc/ssh/sshd_config": "PasswordAuthentication no\nUsePAM yes\n"}}
	want(t, "HOST-SSH-002", file, check.Fail, "")
	file.Files["/etc/ssh/sshd_config"] += "KbdInteractiveAuthentication no\n"
	want(t, "HOST-SSH-002", file, check.Pass, "")

	// A Match block that allows root wins over an unset global value.
	m := &sys.Fake{Files: map[string]string{"/etc/ssh/sshd_config": "PasswordAuthentication no\nMatch Address 10.0.0.0/8\nPermitRootLogin yes\n"}}
	want(t, "HOST-SSH-001", m, check.Fail, "")
}

// M4: the loopback interface is not judged.
func TestPerInterfaceSysctlSkipsLoopback(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{
		"/proc/sys/net/ipv4/conf/all/accept_source_route":     "0",
		"/proc/sys/net/ipv4/conf/default/accept_source_route": "0",
		"/proc/sys/net/ipv4/conf/lo/accept_source_route":      "1",
		"/proc/sys/net/ipv4/conf/eth0/accept_source_route":    "0",
	}}
	id := ""
	for _, r := range append(append([]sysctlRule{}, sysctlRules...), sysctlDepthRules...) {
		if r.key == "net.ipv4.conf.all.accept_source_route" {
			id = r.id
		}
	}
	if id == "" || !perInterfaceSysctl[id] {
		t.Skip("accept_source_route is not a per-interface rule here")
	}
	want(t, id, f, check.Pass, "")
	f.Files["/proc/sys/net/ipv4/conf/eth0/accept_source_route"] = "1"
	want(t, id, f, check.Fail, "eth0")
}

// M5: a baseline SUID name only counts in a folder distributions use.
func TestSUIDKnownDir(t *testing.T) {
	for d, ok := range map[string]bool{"/usr/bin": true, "/bin": true, "/usr/sbin": true, "/usr/lib/openssh": true, "/usr/lib/x86_64-linux-gnu/utempter": true, "/usr/lib/backdoor": false, "/opt/tools": false, "/tmp": false, "/home/deploy/.cache": false, "/usr/local/bin": false} {
		if suidKnownDir(d) != ok {
			t.Errorf("suidKnownDir(%q) = %v, want %v", d, !ok, ok)
		}
	}
	if suidWalkCap("/usr/lib") <= suidWalkCap("/usr/bin") {
		t.Error("/usr/lib needs the higher walk limit")
	}
	f := empty()
	f.Infos["/usr/lib/backdoor/mount"] = sys.FileInfo{Path: "/usr/lib/backdoor/mount", Mode: fs.ModeSetuid | 0o755}
	f.Infos["/usr/bin/mount"] = sys.FileInfo{Path: "/usr/bin/mount", Mode: fs.ModeSetuid | 0o755}
	want(t, "HOST-FS-016", f, check.Fail, "/usr/lib/backdoor/mount")
}

// M7: the file that is applied last decides.
func TestDropInPrecedence(t *testing.T) {
	// libpwquality reads conf.d first and the main file last.
	pw := func(main, drop string) *sys.Fake {
		f := fake(map[string]string{"/etc/pam.d/common-password": "password requisite pam_pwquality.so retry=3\n"}, nil, nil)
		if main != "" {
			f.Files["/etc/security/pwquality.conf"] = main
		}
		if drop != "" {
			f.Files["/etc/security/pwquality.conf.d/50-site.conf"] = drop
		}
		return f
	}
	want(t, "HOST-PWD-003", pw("minlen = 8\n", "minlen = 16\n"), check.Fail, "8")
	want(t, "HOST-PWD-003", pw("minlen = 16\n", "minlen = 8\n"), check.Pass, "")
	want(t, "HOST-PWD-003", pw("", "minlen = 16\n"), check.Pass, "")
	// A minlen= argument on the PAM line overrides both files.
	arg := pw("minlen = 16\n", "")
	arg.Files["/etc/pam.d/common-password"] = "password requisite pam_pwquality.so retry=3 minlen=6\n"
	want(t, "HOST-PWD-003", arg, check.Fail, "6")

	// journald: drop-ins sorted by name, the last one wins over the main file.
	j := fake(map[string]string{
		"/etc/systemd/journald.conf":                    "[Journal]\nStorage=persistent\n",
		"/etc/systemd/journald.conf.d/90-volatile.conf": "[Journal]\nStorage=volatile\n",
	}, nil, nil)
	want(t, "HOST-AUD-010", j, check.Fail, "volatile")
	j.Files["/etc/systemd/journald.conf.d/95-keep.conf"] = "[Journal]\nStorage=persistent\n"
	want(t, "HOST-AUD-010", j, check.Pass, "")
	// The same file name in /etc replaces the one in /usr/lib.
	k := fake(map[string]string{
		"/usr/lib/systemd/journald.conf.d/50-x.conf": "[Journal]\nStorage=none\n",
		"/etc/systemd/journald.conf.d/50-x.conf":     "[Journal]\nStorage=persistent\n",
	}, nil, nil)
	want(t, "HOST-AUD-010", k, check.Pass, "")
}

func TestMinorReviewFixes(t *testing.T) {
	// pam_wheel that only skips the password does not restrict su.
	want(t, "HOST-PAM-003", fake(map[string]string{"/etc/pam.d/su": "auth sufficient pam_wheel.so trust use_uid\n"}, nil, nil), check.Fail, "trust")
	want(t, "HOST-PAM-003", fake(map[string]string{"/etc/pam.d/su": "auth required pam_wheel.so use_uid\n"}, nil, nil), check.Pass, "")

	// sudo Defaults: the last unscoped setting wins and comments do not count.
	sudo := func(text string) *sys.Fake { return fake(map[string]string{"/etc/sudoers": text}, nil, nil) }
	want(t, "HOST-SUDO-001", sudo("Defaults use_pty\nDefaults logfile=\"/var/log/sudo.log\"\n"), check.Pass, "")
	want(t, "HOST-SUDO-001", sudo("Defaults use_pty\nDefaults logfile=\"/var/log/sudo.log\"\nDefaults !use_pty\n"), check.Fail, "use_pty")
	want(t, "HOST-SUDO-001", sudo("Defaults use_pty\n# Defaults logfile=\"/var/log/sudo.log\"\n"), check.Fail, "logfile")

	// Passwordless sudo through Defaults !authenticate, and through an
	// included folder; files sudo itself skips are skipped.
	want(t, "HOST-USR-003", sudo("root ALL=(ALL:ALL) ALL\nDefaults:deploy !authenticate\n"), check.Fail, "authenticate")
	inc := sudo("root ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
	inc.Files["/etc/sudoers.d/deploy.bak"] = "deploy ALL=(ALL) NOPASSWD: ALL\n"
	inc.Files["/etc/sudoers.d/old~"] = "deploy ALL=(ALL) NOPASSWD: ALL\n"
	want(t, "HOST-USR-003", inc, check.Pass, "")
	inc.Files["/etc/sudoers.d/90-deploy"] = "deploy ALL=(ALL) NOPASSWD: ALL\n"
	want(t, "HOST-USR-003", inc, check.Fail, "deploy")

	// A blacklist line alone does not stop a module, and a loaded module fails.
	mod := fake(map[string]string{"/etc/modprobe.d/usb.conf": "blacklist usb-storage\n"}, nil, nil)
	want(t, "HOST-BOOT-004", mod, check.Fail, "blacklist only")
	mod.Files["/etc/modprobe.d/usb.conf"] = "install usb-storage /bin/false\n"
	want(t, "HOST-BOOT-004", mod, check.Pass, "")
	mod.Files["/proc/modules"] = "usb_storage 81920 1 uas, Live 0x0000000000000000\n"
	want(t, "HOST-BOOT-004", mod, check.Fail, "loaded now")

	// AppArmor switched on with nothing loaded confines nothing.
	aa := fake(map[string]string{"/sys/module/apparmor/parameters/enabled": "Y\n", apparmorProfilesPath: ""}, nil, nil)
	want(t, "HOST-MAC-001", aa, check.Fail, "no profile")
	aa.Files[apparmorProfilesPath] = "/usr/sbin/a (complain)\n"
	want(t, "HOST-MAC-001", aa, check.Fail, "complain")
	aa.Files[apparmorProfilesPath] = "/usr/sbin/a (complain)\n/usr/sbin/b (enforce)\n"
	want(t, "HOST-MAC-001", aa, check.Pass, "")

	// Audit rules that suppress or only read are not coverage.
	rules := func(text string) *sys.Fake {
		return fake(map[string]string{"/etc/audit/rules.d/50-x.rules": text}, []string{"/etc/audit"}, map[string]string{"systemctl is-active auditd": "active"})
	}
	want(t, "HOST-AUD-005", rules("-a never,exit -F arch=b64 -S init_module,delete_module\n-e 2\n"), check.Fail, "")
	const ident = "-w /etc/passwd -p wa\n-w /etc/group -p wa\n-w /etc/gshadow -p wa\n-w /etc/sudoers -p wa\n-w /etc/sudoers.d/ -p wa\n"
	want(t, "HOST-AUD-002", rules(ident+"-w /etc/shadow -p wa\n"), check.Pass, "")
	want(t, "HOST-AUD-002", rules(ident+"-w /etc/shadow -p r\n"), check.Fail, "/etc/shadow")
	want(t, "HOST-AUD-002", rules(ident+"-a exit,never -F path=/etc/shadow -F perm=wa\n"), check.Fail, "/etc/shadow")

	// Unattended upgrades commented out are off; the last value wins.
	apt := fake(map[string]string{"/etc/apt/apt.conf.d/20auto-upgrades": "// APT::Periodic::Unattended-Upgrade \"1\";\n"}, nil, nil)
	want(t, "HOST-UPD-001", apt, check.Fail, "")
	apt.Files["/etc/apt/apt.conf.d/20auto-upgrades"] = "APT::Periodic::Unattended-Upgrade \"1\";\n"
	want(t, "HOST-UPD-001", apt, check.Pass, "")
	apt.Files["/etc/apt/apt.conf.d/99-off"] = "APT::Periodic::Unattended-Upgrade \"0\";\n"
	want(t, "HOST-UPD-001", apt, check.Fail, "")
	// dnf-automatic that only downloads does not install anything.
	dnf := fake(map[string]string{"/etc/dnf/automatic.conf": "[commands]\napply_updates = no\n"}, nil, map[string]string{"systemctl is-active dnf-automatic.timer": "active"})
	want(t, "HOST-UPD-001", dnf, check.Fail, "")
	dnf.Files["/etc/dnf/automatic.conf"] = "[commands]\napply_updates = yes\n"
	want(t, "HOST-UPD-001", dnf, check.Pass, "")

	// firewalld's forward chain accepts by policy and rejects at its end.
	if !nftFirewalldForwardRejects("table inet firewalld {\n\tchain filter_FORWARD {\n\t\ttype filter hook forward priority filter + 10; policy accept;\n\t\tct state established,related accept\n\t\treject with icmpx admin-prohibited\n\t}\n}\n") {
		t.Error("the firewalld forward chain ending in reject should count as filtered")
	}
	if nftFirewalldForwardRejects("table inet filter {\n\tchain forward {\n\t\ttype filter hook forward priority 0; policy accept;\n\t}\n}\n") {
		t.Error("a plain accept chain is not filtered")
	}

	// Remote account sources explain ids that are not in the local files.
	n := fake(map[string]string{"/etc/nsswitch.conf": "passwd: files sss\ngroup: files systemd\n"}, nil, nil)
	if got := nssRemoteSources(context.Background(), n); len(got) == 0 || !strings.Contains(strings.Join(got, " "), "sss") {
		t.Errorf("nssRemoteSources = %v, want sss", got)
	}

	// sysrq: 4 and 16 are the harmless functions; 1 enables everything.
	for v, st := range map[string]check.Status{"0": check.Pass, "4": check.Pass, "16": check.Pass, "20": check.Pass, "1": check.Fail, "2": check.Fail, "438": check.Fail} {
		want(t, "HOST-KRN-019", &sys.Fake{Files: map[string]string{"/proc/sys/kernel/sysrq": v}}, st, "")
	}
}

func TestStandardsCorrections(t *testing.T) {
	for id, bad := range map[string]string{"HOST-KRN-001": "CWE-344", "HOST-BOOT-007": "CWE-344", "HOST-PWD-005": "CWE-262"} {
		for _, c := range check.Get(id).Standards.CWE {
			if c == bad {
				t.Errorf("%s still maps to %s", id, bad)
			}
		}
	}
	for _, id := range []string{"HOST-PAM-004", "HOST-PAM-005", "HOST-PAM-006", "HOST-PAM-007"} {
		for _, r := range check.Get(id).Refs {
			if strings.Contains(r.Title, "800-63B") && id != "HOST-PAM-007" {
				t.Errorf("%s cites NIST SP 800-63B, which does not ask for this control", id)
			}
		}
	}
}
