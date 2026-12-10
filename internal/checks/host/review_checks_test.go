package host

import (
	"io/fs"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func TestSSHLimits(t *testing.T) {
	for in, wantOK := range map[string]bool{"10:30:60": true, "10": true, "10:30": false, "a:b:c": false, "": false} {
		if _, _, _, ok := sshMaxStartups(in); ok != wantOK {
			t.Errorf("sshMaxStartups(%q) ok = %v", in, ok)
		}
	}
	if s, r, f, _ := sshMaxStartups("20"); s != 20 || r != 100 || f != 20 {
		t.Errorf("a single number N means N:100:N, got %d:%d:%d", s, r, f)
	}
	// Config files only: the OpenSSH defaults (10:30:100, interval 0) apply.
	file := &sys.Fake{Files: map[string]string{"/etc/ssh/sshd_config": "PermitRootLogin no\n"}}
	want(t, "HOST-SSH-014", file, check.Fail, "default")
	file.Files["/etc/ssh/sshd_config"] += "MaxStartups 10:30:60\nClientAliveInterval 5m\n"
	want(t, "HOST-SSH-014", file, check.Pass, "")
	file.Files["/etc/ssh/sshd_config"] += "ClientAliveCountMax 0\n"
	want(t, "HOST-SSH-014", file, check.Fail, "clientalivecountmax")
	want(t, "HOST-SSH-014", empty(), check.Skip, "")
}

func TestSSHPostQuantumKex(t *testing.T) {
	host := func(version, kex string) *sys.Fake {
		f := empty()
		f.Files["/etc/os-release"] = "ID=ubuntu\nVERSION_ID=\"24.04\"\n"
		f.Files["/var/lib/dpkg/status"] = "Package: openssh-server\nStatus: install ok installed\nVersion: " + version + "\n"
		f.Commands["sshd -T"] = "permitrootlogin no\n" + kex
		return f
	}
	want(t, "HOST-SSH-015", host("1:9.6p1-3ubuntu13", "kexalgorithms curve25519-sha256,ecdh-sha2-nistp256\n"), check.Fail, "curve25519-sha256")
	want(t, "HOST-SSH-015", host("1:9.6p1-3ubuntu13", "kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"), check.Pass, "")
	want(t, "HOST-SSH-015", host("1:10.0p1-1", "kexalgorithms mlkem768x25519-sha256\n"), check.Pass, "")
	// Older releases cannot offer one, and an unknown version is not judged.
	want(t, "HOST-SSH-015", host("1:8.2p1-4ubuntu0.11", "kexalgorithms curve25519-sha256\n"), check.Skip, "")
	f := empty()
	f.Commands["sshd -T"] = "permitrootlogin no\nkexalgorithms curve25519-sha256\n"
	want(t, "HOST-SSH-015", f, check.Skip, "")
	if c := check.Get("HOST-SSH-015"); c.Severity != check.Info {
		t.Error("HOST-SSH-015 is informational")
	}
}

func TestUserSSHFolders(t *testing.T) {
	f := empty()
	want(t, "HOST-SSH-016", f, check.Skip, "")
	f.Files["/home/ana/.ssh"] = ""
	f.Infos["/home/ana/.ssh"] = sys.FileInfo{Path: "/home/ana/.ssh", Mode: fs.ModeDir | 0o700, IsDir: true}
	f.Files["/home/ana/.ssh/id_rsa"] = ""
	f.Infos["/home/ana/.ssh/id_rsa"] = sys.FileInfo{Path: "/home/ana/.ssh/id_rsa", Mode: 0o600}
	f.Files["/home/ana/.ssh/id_rsa.pub"] = ""
	f.Infos["/home/ana/.ssh/id_rsa.pub"] = sys.FileInfo{Path: "/home/ana/.ssh/id_rsa.pub", Mode: 0o644}
	want(t, "HOST-SSH-016", f, check.Pass, "")
	f.Infos["/home/ana/.ssh/id_rsa"] = sys.FileInfo{Path: "/home/ana/.ssh/id_rsa", Mode: 0o640}
	want(t, "HOST-SSH-016", f, check.Fail, "id_rsa")
	f.Infos["/home/ana/.ssh/id_rsa"] = sys.FileInfo{Path: "/home/ana/.ssh/id_rsa", Mode: 0o600}
	f.Infos["/home/ana/.ssh"] = sys.FileInfo{Path: "/home/ana/.ssh", Mode: fs.ModeDir | 0o750, IsDir: true}
	want(t, "HOST-SSH-016", f, check.Fail, "0700")
	// A key that is a link is judged by its target.
	f.Infos["/home/ana/.ssh"] = sys.FileInfo{Path: "/home/ana/.ssh", Mode: fs.ModeDir | 0o700, IsDir: true}
	link(f, "/home/ana/.ssh/id_rsa", "/srv/keys/ana", 0o600, 1000)
	want(t, "HOST-SSH-016", f, check.Pass, "")
}

func TestSudoDefaultsAndOwnership(t *testing.T) {
	sudo := func(main string) *sys.Fake {
		f := empty()
		f.Files["/etc/sudoers"] = main
		f.Infos["/etc/sudoers"] = sys.FileInfo{Path: "/etc/sudoers", Mode: 0o440}
		return f
	}
	want(t, "HOST-SUDO-002", sudo("Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n"), check.Pass, "")
	for text, mention := range map[string]string{
		"Defaults !env_reset\n":                      "env_reset",
		"Defaults timestamp_timeout=-1\n":            "timestamp_timeout",
		"Defaults timestamp_timeout=60\n":            "timestamp_timeout",
		"Defaults env_keep += \"LD_PRELOAD HOME\"\n": "LD_PRELOAD",
		"Defaults:deploy !authenticate\n":            "authenticate",
	} {
		want(t, "HOST-SUDO-002", sudo("root ALL=(ALL:ALL) ALL\n"+text), check.Fail, mention)
	}
	want(t, "HOST-SUDO-002", empty(), check.Skip, "")

	want(t, "HOST-SUDO-003", sudo("root ALL=(ALL:ALL) ALL\n"), check.Pass, "")
	w := sudo("root ALL=(ALL:ALL) ALL\n")
	w.Infos["/etc/sudoers"] = sys.FileInfo{Path: "/etc/sudoers", Mode: 0o464}
	want(t, "HOST-SUDO-003", w, check.Fail, "/etc/sudoers")
	o := sudo("root ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
	o.Files["/etc/sudoers.d"] = ""
	o.Infos["/etc/sudoers.d"] = sys.FileInfo{Path: "/etc/sudoers.d", Mode: fs.ModeDir | 0o750, IsDir: true}
	o.Files["/etc/sudoers.d/app"] = "app ALL=(root) /usr/bin/systemctl restart app\n"
	o.Infos["/etc/sudoers.d/app"] = sys.FileInfo{Path: "/etc/sudoers.d/app", Mode: 0o440}
	want(t, "HOST-SUDO-003", o, check.Pass, "")
	o.Infos["/etc/sudoers.d/app"] = sys.FileInfo{Path: "/etc/sudoers.d/app", Mode: 0o440, UID: 1001}
	want(t, "HOST-SUDO-003", o, check.Fail, "/etc/sudoers.d/app")
	want(t, "HOST-SUDO-003", empty(), check.Skip, "")
}

func TestSysctlPersistenceDrift(t *testing.T) {
	f := empty()
	want(t, "HOST-KRN-032", f, check.Skip, "")
	f.Files["/proc/sys/kernel/randomize_va_space"] = "2"
	f.Files["/usr/lib/sysctl.d/50-default.conf"] = "kernel.randomize_va_space = 0\n"
	f.Files["/etc/sysctl.d/60-site.conf"] = "kernel/randomize_va_space=2\n-net.does.not.exist = 1\nnet.ipv4.conf.*.rp_filter = 1\n"
	want(t, "HOST-KRN-032", f, check.Pass, "") // the later file wins
	// /etc/sysctl.conf is applied last, so it wins over every drop-in.
	f.Files["/etc/sysctl.conf"] = "kernel.randomize_va_space = 0\n"
	want(t, "HOST-KRN-032", f, check.Fail, "kernel.randomize_va_space: running 2, persisted 0")
	// A file in /etc replaces the same name in /usr/lib.
	g := empty()
	g.Files["/proc/sys/kernel/randomize_va_space"] = "2"
	g.Files["/usr/lib/sysctl.d/50-x.conf"] = "kernel.randomize_va_space = 0\n"
	g.Files["/etc/sysctl.d/50-x.conf"] = "kernel.randomize_va_space = 2\n"
	want(t, "HOST-KRN-032", g, check.Pass, "")
	// Files that set nothing this tool checks.
	h := empty()
	h.Files["/etc/sysctl.d/10-vm.conf"] = "vm.swappiness = 10\n"
	want(t, "HOST-KRN-032", h, check.Skip, "")
}

func TestCPUMitigations(t *testing.T) {
	f := empty()
	want(t, "HOST-KRN-033", f, check.Skip, "")
	f.Files["/sys/devices/system/cpu/vulnerabilities/meltdown"] = "Mitigation: PTI\n"
	f.Files["/sys/devices/system/cpu/vulnerabilities/tsx_async_abort"] = "Not affected\n"
	f.Files["/proc/cmdline"] = "ro quiet\n"
	want(t, "HOST-KRN-033", f, check.Pass, "")
	f.Files["/sys/devices/system/cpu/vulnerabilities/mds"] = "Vulnerable: Clear CPU buffers attempted, no microcode\n"
	want(t, "HOST-KRN-033", f, check.Fail, "mds")
	delete(f.Files, "/sys/devices/system/cpu/vulnerabilities/mds")
	f.Files["/proc/cmdline"] = "ro quiet mitigations=off\n"
	want(t, "HOST-KRN-033", f, check.Fail, "mitigations=off")
}

func TestRareProtocolsAndEarlyAudit(t *testing.T) {
	f := empty()
	f.Files["/etc/modprobe.d/net.conf"] = "install dccp /bin/false\ninstall sctp /bin/true\ninstall rds /bin/false\nblacklist tipc\n"
	want(t, "HOST-BOOT-009", f, check.Fail, "tipc")
	f.Files["/etc/modprobe.d/net.conf"] += "install tipc /bin/false\n"
	want(t, "HOST-BOOT-009", f, check.Pass, "")
	f.Files["/proc/modules"] = "sctp 421888 4 - Live 0x0000000000000000\n"
	want(t, "HOST-BOOT-009", f, check.Fail, "sctp")

	a := fake(nil, []string{"/etc/audit"}, nil)
	want(t, "HOST-AUD-012", a, check.Incomplete, "")
	for cmdline, st := range map[string]check.Status{
		"ro quiet":                                check.Fail,
		"ro audit=1":                              check.Fail,
		"ro audit=1 audit_backlog_limit=64":       check.Fail,
		"ro audit=0 audit_backlog_limit=8192":     check.Fail,
		"ro audit=1 audit_backlog_limit=8192":     check.Pass,
		"ro audit_backlog_limit=16384 audit=1 rw": check.Pass,
	} {
		a.Files["/proc/cmdline"] = cmdline + "\n"
		want(t, "HOST-AUD-012", a, st, "")
	}
	want(t, "HOST-AUD-012", fake(map[string]string{"/proc/cmdline": "ro\n"}, nil, nil), check.Skip, "")
}

func TestExtendedAuditRules(t *testing.T) {
	const full = "-a always,exit -F arch=b64 -S fchmod,fchmodat,fchown,fchownat,setxattr -k perm_mod\n" +
		"-a always,exit -F arch=b64 -S unlinkat,renameat -k delete\n-a always,exit -F arch=b64 -S mount -k mounts\n" +
		"-a always,exit -F arch=b64 -S openat -F exit=-EACCES -k access\n-a always,exit -F arch=b64 -S openat -F exit=-EPERM -k access\n" +
		"-a always,exit -F arch=b64 -S sethostname,setdomainname -k net\n-w /etc/hosts -p wa -k net\n"
	rules := func(text string) *sys.Fake {
		return fake(map[string]string{"/etc/audit/rules.d/60-x.rules": text}, []string{"/etc/audit"}, map[string]string{"systemctl is-active auditd": "active"})
	}
	want(t, "HOST-AUD-013", rules(full), check.Pass, "") // the arm64 forms alone are enough
	want(t, "HOST-AUD-013", rules("-w /etc/passwd -p wa\n"), check.Fail, "mount")
	for drop, mention := range map[string]string{
		"-a always,exit -F arch=b64 -S mount -k mounts\n":                 "mount",
		"-a always,exit -F arch=b64 -S openat -F exit=-EPERM -k access\n": "-EPERM",
		"-w /etc/hosts -p wa -k net\n":                                    "/etc/hosts",
	} {
		text := ""
		for _, l := range splitKeep(full) {
			if l != drop {
				text += l
			}
		}
		want(t, "HOST-AUD-013", rules(text), check.Fail, mention)
	}
	// A never rule suppresses the event: it is not coverage.
	want(t, "HOST-AUD-013", rules(full+"-a never,exit -F arch=b64 -S mount\n"), check.Pass, "")
	want(t, "HOST-AUD-013", rules("-a never,exit -F arch=b64 -S mount -F exit=-EACCES -F exit=-EPERM\n"), check.Fail, "mount")
	want(t, "HOST-AUD-013", empty(), check.Skip, "")
}

func splitKeep(s string) []string {
	var out []string
	for len(s) > 0 {
		i := 0
		for i < len(s) && s[i] != '\n' {
			i++
		}
		if i < len(s) {
			i++
		}
		out = append(out, s[:i])
		s = s[i:]
	}
	return out
}

func TestRescueShellAndCtrlAltDel(t *testing.T) {
	base := func() *sys.Fake {
		f := empty()
		f.Files["/usr/lib/systemd/system/rescue.service"] = "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell rescue\n"
		f.Files["/usr/lib/systemd/system/emergency.service"] = "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n"
		f.Commands["systemctl is-enabled ctrl-alt-del.target"] = "masked"
		return f
	}
	want(t, "HOST-BOOT-010", empty(), check.Skip, "")
	want(t, "HOST-BOOT-010", base(), check.Pass, "")

	f := base()
	f.Commands["systemctl is-enabled ctrl-alt-del.target"] = "alias"
	want(t, "HOST-BOOT-010", f, check.Fail, "ctrl-alt-del")
	link(f, "/etc/systemd/system/ctrl-alt-del.target", "/dev/null", fs.ModeDevice|fs.ModeCharDevice|0o666, 0)
	want(t, "HOST-BOOT-010", f, check.Pass, "")
	link(f, "/etc/systemd/system/ctrl-alt-del.target", "/usr/lib/systemd/system/reboot.target", 0o644, 0)
	want(t, "HOST-BOOT-010", f, check.Fail, "ctrl-alt-del")

	g := base()
	g.Files["/etc/systemd/system/emergency.service.d/10-shell.conf"] = "[Service]\nExecStart=\nExecStart=-/bin/sh\n"
	want(t, "HOST-BOOT-010", g, check.Fail, "emergency.service does not start sulogin")
	// A local copy in /etc replaces the packaged unit.
	h := base()
	h.Files["/etc/systemd/system/rescue.service"] = "[Service]\nExecStart=-/bin/bash\n"
	want(t, "HOST-BOOT-010", h, check.Fail, "rescue.service")
	k := base()
	k.Files["/etc/systemd/system/rescue.service.d/force.conf"] = "[Service]\nEnvironment=SYSTEMD_SULOGIN_FORCE=1\n"
	want(t, "HOST-BOOT-010", k, check.Fail, "SYSTEMD_SULOGIN_FORCE")
	if sulogForce([]string{"HOME=/root", "\"SYSTEMD_SULOGIN_FORCE=0\""}) {
		t.Error("SYSTEMD_SULOGIN_FORCE=0 is off")
	}
}

func TestAccessControlAfterReboot(t *testing.T) {
	want(t, "HOST-MAC-002", empty(), check.Skip, "")
	f := empty()
	f.Files["/etc/selinux/config"] = "# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n"
	want(t, "HOST-MAC-002", f, check.Pass, "")
	f.Files["/etc/selinux/config"] = "SELINUX=permissive\nSELINUXTYPE=targeted\n"
	want(t, "HOST-MAC-002", f, check.Fail, "permissive")
	f.Files["/etc/selinux/config"] = "SELINUX=disabled\n"
	want(t, "HOST-MAC-002", f, check.Fail, "disabled")
	a := empty()
	a.Files[apparmorProfilesPath] = "/usr/sbin/a (enforce)\n/usr/sbin/b (enforce)\n"
	want(t, "HOST-MAC-002", a, check.Pass, "")
	a.Files[apparmorProfilesPath] += "/usr/sbin/c (complain)\n"
	want(t, "HOST-MAC-002", a, check.Fail, "/usr/sbin/c")
	a.IncompleteFiles[apparmorProfilesPath] = true
	a.Files[apparmorProfilesPath] = "/usr/sbin/a (enforce)\n"
	want(t, "HOST-MAC-002", a, check.Incomplete, "")
}

func TestLoaderAndTmpMounts(t *testing.T) {
	want(t, "HOST-FS-024", empty(), check.Skip, "")
	f := empty()
	f.Files["/etc/ld.so.conf"] = "include /etc/ld.so.conf.d/*.conf\n/opt/vendor/lib\n"
	f.Infos["/etc/ld.so.conf"] = sys.FileInfo{Path: "/etc/ld.so.conf", Mode: 0o644}
	f.Infos["/opt/vendor/lib"] = sys.FileInfo{Path: "/opt/vendor/lib", Mode: fs.ModeDir | 0o755, IsDir: true}
	link(f, "/lib", "/usr/lib", fs.ModeDir|0o755, 0)
	want(t, "HOST-FS-024", f, check.Pass, "")
	f.Files["/etc/ld.so.preload"] = "# nothing\n\n"
	want(t, "HOST-FS-024", f, check.Pass, "")
	f.Files["/etc/ld.so.preload"] = "/usr/lib/libaudit-hook.so\n"
	want(t, "HOST-FS-024", f, check.Fail, "libaudit-hook.so")
	delete(f.Files, "/etc/ld.so.preload")
	f.Infos["/opt/vendor/lib"] = sys.FileInfo{Path: "/opt/vendor/lib", Mode: fs.ModeDir | 0o775, IsDir: true}
	want(t, "HOST-FS-024", f, check.Fail, "/opt/vendor/lib")
	f.Infos["/opt/vendor/lib"] = sys.FileInfo{Path: "/opt/vendor/lib", Mode: fs.ModeDir | 0o755, IsDir: true, UID: 1001}
	want(t, "HOST-FS-024", f, check.Fail, "not owned by root")
	f.Infos["/opt/vendor/lib"] = sys.FileInfo{Path: "/opt/vendor/lib", Mode: fs.ModeDir | 0o755, IsDir: true}
	f.Infos["/etc/ld.so.conf"] = sys.FileInfo{Path: "/etc/ld.so.conf", Mode: 0o664}
	want(t, "HOST-FS-024", f, check.Fail, "/etc/ld.so.conf")

	m := empty()
	want(t, "HOST-FS-023", m, check.Incomplete, "")
	m.Files["/proc/mounts"] = "/dev/sda1 / ext4 rw 0 0\ntmpfs /tmp tmpfs rw,nosuid 0 0\n"
	want(t, "HOST-FS-023", m, check.Fail, "/dev/shm")
	m.Files["/proc/mounts"] += "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
	want(t, "HOST-FS-023", m, check.Pass, "")
}

func TestCryptoPolicy(t *testing.T) {
	for p, bad := range map[string]bool{"DEFAULT": false, "FUTURE": false, "FIPS": false, "FIPS:OSPP": false, "LEGACY": true, "legacy": true, "DEFAULT:SHA1": true, "DEFAULT:NO-SHA1": false, "LEGACY:AD-SUPPORT": true} {
		if (cryptoPolicyIssue(p) != "") != bad {
			t.Errorf("cryptoPolicyIssue(%q) = %q", p, cryptoPolicyIssue(p))
		}
	}
	want(t, "HOST-CRYPTO-001", empty(), check.Skip, "")
	f := empty()
	f.Files["/etc/crypto-policies/config"] = "# set by the administrator\nDEFAULT\n"
	want(t, "HOST-CRYPTO-001", f, check.Pass, "")
	f.Files["/etc/crypto-policies/config"] = "DEFAULT:SHA1\n"
	want(t, "HOST-CRYPTO-001", f, check.Fail, "SHA1")
	f.Files["/etc/crypto-policies/config"] = "DEFAULT\n"
	f.Files["/etc/crypto-policies/state/current"] = "LEGACY\n"
	want(t, "HOST-CRYPTO-001", f, check.Fail, "differs")
	f.Files["/etc/crypto-policies/config"] = "\n"
	delete(f.Files, "/etc/crypto-policies/state/current")
	want(t, "HOST-CRYPTO-001", f, check.Incomplete, "")
}
