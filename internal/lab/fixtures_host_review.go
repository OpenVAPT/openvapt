package lab

import (
	"io/fs"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// Fixtures for the host review of 2026-12-09: the boot loader password in a
// generated grub.cfg, the loaded AppArmor profile list, sudoers Defaults and
// file ownership, SSH limits and user key folders, sysctl persistence, CPU
// mitigations, rarely used network protocol modules, early-boot auditing,
// wider audit rules, the rescue shell, the dynamic loader and the
// system-wide crypto policy. Each weakness in the vulnerable lab has its
// fix in the hardened lab. The file name sorts after fixtures_host.go, so
// it may replace what that file sets.

const (
	labRescueUnit    = "[Unit]\nDescription=Rescue Shell\n[Service]\nEnvironment=HOME=/root\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell rescue\nType=idle\n"
	labEmergencyUnit = "[Unit]\nDescription=Emergency Shell\n[Service]\nEnvironment=HOME=/root\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\nType=idle\n"
)

func replaceSSHD(f *sys.Fake, old, repl string) {
	for k, v := range f.Commands {
		if strings.HasPrefix(k, "sshd -T") {
			f.Commands[k] = strings.Replace(v, old, repl, 1)
		}
	}
}

func init() { Register(hostReviewVulnerable, hostReviewHardened) }

func hostReviewVulnerable(f *sys.Fake) {
	// HOST-FS-023: /dev/shm is a plain folder on the root filesystem.
	f.Files["/proc/mounts"] = strings.Replace(f.Files["/proc/mounts"], "tmpfs /dev/shm tmpfs rw 0 0\n", "", 1)

	// HOST-SSH-014: a wide-open login queue and no keep-alive checks.
	appendSSHD(f, "maxstartups 100:30:200\nmaxsessions 50\nclientaliveinterval 0\nclientalivecountmax 3\n")

	// HOST-SSH-016: a key folder others can enter and a private key they can read.
	dir(f, "/home/deploy/.ssh", 0o755)
	f.Files["/home/deploy/.ssh/id_ed25519"] = ""
	f.Infos["/home/deploy/.ssh/id_ed25519"] = sys.FileInfo{Path: "/home/deploy/.ssh/id_ed25519", Mode: 0o644, UID: 1000, GID: 1000}
	f.Files["/home/deploy/.ssh/id_ed25519.pub"] = ""
	f.Infos["/home/deploy/.ssh/id_ed25519.pub"] = sys.FileInfo{Path: "/home/deploy/.ssh/id_ed25519.pub", Mode: 0o644, UID: 1000, GID: 1000}

	// HOST-SUDO-002 and HOST-SUDO-003: a drop-in a normal user owns, which
	// switches off the password and keeps a loader variable.
	f.Files["/etc/sudoers"] += "@includedir /etc/sudoers.d\n"
	f.Infos["/etc/sudoers"] = sys.FileInfo{Path: "/etc/sudoers", Mode: 0o440}
	dir(f, "/etc/sudoers.d", 0o755)
	f.Files["/etc/sudoers.d/90-deploy"] = "Defaults:deploy !authenticate\nDefaults timestamp_timeout=-1\nDefaults env_keep += \"LD_PRELOAD\"\n"
	f.Infos["/etc/sudoers.d/90-deploy"] = sys.FileInfo{Path: "/etc/sudoers.d/90-deploy", Mode: 0o664, UID: 1000, GID: 1000}

	// HOST-KRN-032: the file says hardened, the running kernel says otherwise.
	f.Files["/etc/sysctl.d/99-hardening.conf"] = "kernel.randomize_va_space = 2\nkernel.kptr_restrict = 1\n"

	// HOST-KRN-033 and HOST-AUD-012: mitigations off, no early audit.
	f.Files["/proc/cmdline"] = "BOOT_IMAGE=/boot/vmlinuz root=/dev/sda1 ro quiet mitigations=off\n"
	f.Files["/sys/devices/system/cpu/vulnerabilities/meltdown"] = "Vulnerable\n"
	f.Files["/sys/devices/system/cpu/vulnerabilities/spectre_v2"] = "Vulnerable\n"
	f.Files["/sys/devices/system/cpu/vulnerabilities/mds"] = "Vulnerable; SMT vulnerable\n"

	// HOST-BOOT-009: sctp is only blacklisted and is loaded now.
	f.Files["/etc/modprobe.d/blacklist-rare-network.conf"] = "blacklist sctp\n"
	f.Files["/proc/modules"] += "sctp 421888 0 - Live 0x0000000000000000\n"

	// HOST-BOOT-010: a drop-in swaps the rescue login for a plain shell,
	// and Ctrl+Alt+Del still reboots.
	f.Files["/usr/lib/systemd/system/rescue.service"] = labRescueUnit
	f.Files["/usr/lib/systemd/system/emergency.service"] = labEmergencyUnit
	f.Files["/etc/systemd/system/rescue.service.d/override.conf"] = "[Service]\nExecStart=\nExecStart=-/bin/bash\n"
	f.Commands["systemctl is-enabled ctrl-alt-del.target"] = "alias"

	// HOST-MAC-002: profiles loaded in complain mode only log.
	f.Files["/sys/kernel/security/apparmor/profiles"] = "/usr/sbin/mysqld (complain)\n/usr/sbin/tcpdump (complain)\n"

	// HOST-FS-024: a preloaded library and a loader file anyone can edit.
	f.Files["/etc/ld.so.preload"] = "/usr/local/lib/libhook.so\n"
	f.Files["/etc/ld.so.conf"] = "include /etc/ld.so.conf.d/*.conf\n"
	file(f, "/etc/ld.so.conf.d/app.conf", "/opt/app/lib\n", 0o666)
	dir(f, "/opt/app/lib", 0o777)

	// HOST-CRYPTO-001: the legacy policy, set for one old client.
	f.Files["/etc/crypto-policies/config"] = "LEGACY\n"
	f.Files["/etc/crypto-policies/state/current"] = "LEGACY\n"
}

func hostReviewHardened(f *sys.Fake) {
	// HOST-BOOT-001: the generated grub.cfg carries the superuser and hash.
	file(f, "/boot/grub/grub.cfg", "set superusers=\"admin\"\npassword_pbkdf2 admin grub.pbkdf2.sha512.10000.LABHASH\nmenuentry 'Linux' --unrestricted {\n}\n", 0o600)

	// HOST-MAC-001 and HOST-MAC-002: every loaded profile enforces.
	f.Files["/sys/kernel/security/apparmor/profiles"] = "/usr/sbin/mysqld (enforce)\n/usr/sbin/tcpdump (enforce)\n/usr/bin/man (enforce)\n"

	// HOST-SSH-014 and HOST-SSH-015.
	appendSSHD(f, "maxstartups 10:30:60\nmaxsessions 10\nclientaliveinterval 300\nclientalivecountmax 3\n")
	replaceSSHD(f, "kexalgorithms curve25519-sha256\n", "kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n")

	// HOST-SSH-016.
	dir(f, "/root/.ssh", 0o700)
	file(f, "/root/.ssh/id_ed25519", "", 0o600)
	file(f, "/root/.ssh/id_ed25519.pub", "", 0o644)

	// HOST-SUDO-002 and HOST-SUDO-003.
	f.Files["/etc/sudoers"] += "Defaults timestamp_timeout=5\n@includedir /etc/sudoers.d\n"
	f.Infos["/etc/sudoers"] = sys.FileInfo{Path: "/etc/sudoers", Mode: 0o440}
	dir(f, "/etc/sudoers.d", 0o750)
	file(f, "/etc/sudoers.d/10-admins", "%admins ALL=(ALL:ALL) ALL\n", 0o440)

	// HOST-KRN-032: the persisted values are the running ones.
	f.Files["/etc/sysctl.d/99-hardening.conf"] = "kernel.randomize_va_space = 2\nkernel.kptr_restrict = 1\n"

	// HOST-KRN-033 and HOST-AUD-012.
	f.Files["/proc/cmdline"] = "BOOT_IMAGE=/boot/vmlinuz root=/dev/sda1 ro quiet audit=1 audit_backlog_limit=8192\n"
	f.Files["/sys/devices/system/cpu/vulnerabilities/meltdown"] = "Mitigation: PTI\n"
	f.Files["/sys/devices/system/cpu/vulnerabilities/spectre_v2"] = "Mitigation: Enhanced / Automatic IBRS; IBPB: conditional; RSB filling\n"
	f.Files["/sys/devices/system/cpu/vulnerabilities/mds"] = "Not affected\n"

	// HOST-BOOT-009.
	f.Files["/etc/modprobe.d/openvapt-net-protocols.conf"] = "install dccp /bin/false\ninstall sctp /bin/false\ninstall rds /bin/false\ninstall tipc /bin/false\n"

	// HOST-AUD-013.
	f.Files["/etc/audit/rules.d/60-extended.rules"] = "-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,chown,fchown,lchown,fchownat,setxattr -F auid>=1000 -F auid!=unset -k perm_mod\n" +
		"-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete\n" +
		"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts\n" +
		"-a always,exit -F arch=b64 -S open,openat,creat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access\n" +
		"-a always,exit -F arch=b64 -S open,openat,creat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access\n" +
		"-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale\n-w /etc/hosts -p wa -k system-locale\n"

	// HOST-BOOT-010: packaged units untouched, Ctrl+Alt+Del masked.
	f.Files["/usr/lib/systemd/system/rescue.service"] = labRescueUnit
	f.Files["/usr/lib/systemd/system/emergency.service"] = labEmergencyUnit
	f.Files["/etc/systemd/system/ctrl-alt-del.target"] = ""
	f.Infos["/etc/systemd/system/ctrl-alt-del.target"] = sys.FileInfo{Path: "/etc/systemd/system/ctrl-alt-del.target", Mode: fs.ModeSymlink | 0o777, Target: &sys.FileInfo{Path: "/dev/null", Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666}}

	// HOST-FS-024: no preload, loader files and folders owned by root.
	file(f, "/etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n", 0o644)
	dir(f, "/etc/ld.so.conf.d", 0o755)
	file(f, "/etc/ld.so.conf.d/libc.conf", "/usr/local/lib\n", 0o644)
	dir(f, "/usr/local/lib", 0o755)
	dir(f, "/usr/lib", 0o755)

	// HOST-CRYPTO-001.
	f.Files["/etc/crypto-policies/config"] = "DEFAULT\n"
	f.Files["/etc/crypto-policies/state/current"] = "DEFAULT\n"
}
