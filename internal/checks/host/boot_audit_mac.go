package host

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// Rarely used network protocols, audit from the first moment of boot,
// wider audit rules, the rescue shell and Ctrl+Alt+Del, the access control
// mode kept across reboots and the system-wide cryptographic policy. Only
// configuration files, /proc and /sys are read.

var (
	refSystemdSpecial  = check.Ref{Title: "systemd.special(7), systemd (rescue.target, emergency.target, ctrl-alt-del.target)", URL: "https://www.freedesktop.org/software/systemd/man/latest/systemd.special.html"}
	refCryptoPolicies  = check.Ref{Title: "crypto-policies(7), Debian manual pages", URL: "https://manpages.debian.org/unstable/crypto-policies/crypto-policies.7.en.html"}
	refUpdateCryptoPol = check.Ref{Title: "update-crypto-policies(8), Debian manual pages", URL: "https://manpages.debian.org/unstable/crypto-policies/update-crypto-policies.8.en.html"}
	refLSMDocs         = check.Ref{Title: "Linux kernel documentation, Linux Security Module usage (SELinux, AppArmor)", URL: "https://docs.kernel.org/admin-guide/LSM/index.html"}
	systemdUnitDirs    = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}
	rareNetModules     = []string{"dccp", "sctp", "rds", "tipc"}
)

// unitSettings returns every value given for key in the first copy of unit
// found in the systemd unit folders, followed by its drop-ins in file name
// order. An empty assignment clears what came before, as systemd does.
// found is false when the unit file is in none of the folders.
func unitSettings(ctx context.Context, s sys.System, unit, key string) (vals []string, found, unreadable bool) {
	var files []string
	for _, d := range systemdUnitDirs {
		if _, st := readState(ctx, s, d+"/"+unit); st != fileMissing {
			files = append(files, d+"/"+unit)
			found = true
			break
		}
	}
	if !found {
		return nil, false, false
	}
	dropDirs := make([]string, len(systemdUnitDirs))
	for i, d := range systemdUnitDirs {
		dropDirs[i] = d + "/" + unit + ".d"
	}
	files = append(files, collect.DropIns(s, dropDirs...)...)
	for _, f := range files {
		text, st := readState(ctx, s, f)
		if st == fileUnreadable {
			unreadable = true
		}
		for _, raw := range strings.Split(text, "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(raw), "=")
			if !ok || strings.TrimSpace(k) != key {
				continue
			}
			if v = strings.TrimSpace(v); v == "" {
				vals = nil
				continue
			}
			vals = append(vals, v)
		}
	}
	return vals, true, unreadable
}

// unitMasked reports whether the administrator's copy of unit is masked: a
// link to /dev/null or an empty file in /etc/systemd/system.
func unitMasked(ctx context.Context, s sys.System, unit string) bool {
	p := "/etc/systemd/system/" + unit
	st, err := s.Stat(p)
	if err != nil {
		return false
	}
	if st.Mode&fs.ModeSymlink != 0 {
		return st.Target != nil && st.Target.Path == "/dev/null"
	}
	text, rs := readState(ctx, s, p)
	return rs == fileRead && strings.TrimSpace(text) == ""
}

// cryptoPolicyIssue judges one policy name such as DEFAULT, LEGACY or
// DEFAULT:SHA1.
func cryptoPolicyIssue(policy string) string {
	parts := strings.Split(strings.ToUpper(policy), ":")
	if parts[0] == "LEGACY" {
		return "LEGACY allows TLS 1.0 and 1.1, 3DES, DSA and SHA-1 signatures"
	}
	for _, sub := range parts[1:] {
		switch sub {
		case "SHA1":
			return "the SHA1 subpolicy accepts SHA-1 signatures again"
		case "AD-SUPPORT-LEGACY":
			// The subpolicy file sets cipher@kerberos RC4-128+ and
			// hash@kerberos MD5+.
			return "the AD-SUPPORT-LEGACY subpolicy turns RC4 and MD5 back on for Kerberos"
		}
	}
	return ""
}

func firstActiveLine(text string) string {
	if l := activeLines(text); len(l) > 0 {
		return strings.Fields(l[0])[0]
	}
	return ""
}

func init() {
	check.Register(&check.Check{
		ID:        "HOST-BOOT-009",
		Title:     "Rarely Used Network Protocol Modules Not Disabled",
		Domain:    check.DomainHost,
		Severity:  check.Low,
		Category:  check.CatConfig,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:L",
		Summary:   "Checks that the DCCP, SCTP, RDS and TIPC protocol modules are refused in modprobe.d and not loaded.",
		Rationale: "These protocols are rarely needed on a general server, yet on many kernels any local user can make the kernel load them simply by opening a socket of that type. Each has a history of kernel flaws that gave a local user root. Refusing the modules removes that code from reach.",
		Detection: "Reads the modprobe.d folders (/etc, /run, /usr/local/lib, /usr/lib and /lib) for an  install <module> /bin/false  (or /bin/true) line for each of dccp, sctp, rds and tipc. A  blacklist  line alone does not pass, because it does not stop the module loading on demand. Also reads /proc/modules and fails when one is loaded now. An unreadable modprobe.d file makes the result incomplete.",
		Fix:       "Create /etc/modprobe.d/openvapt-net-protocols.conf with one line per module:  install dccp /bin/false ,  install sctp /bin/false ,  install rds /bin/false ,  install tipc /bin/false . Caution: telecom signalling, some cluster software and WebRTC gateways use SCTP, and some clusters use TIPC or RDS; leave out any module your software needs and record the exception.",
		Verify:    "modprobe -n -v dccp sctp rds tipc  prints install /bin/false for each;  lsmod | grep -E 'dccp|sctp|rds|tipc'  prints nothing.",
		Refs:      []check.Ref{refModprobeD, refCISBenchmarks},
		Standards: check.Standards{CWE: []string{"CWE-1188"}, NIST: []string{"CM-7", "SC-7"}, CISTopic: "Disable unused network protocols (CIS Controls v8.1 4.8)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return []check.Result{modulesDisabled(ctx, s, rareNetModules, "Rarely used network protocol modules")}
		},
	})

	check.Register(&check.Check{
		ID:        "HOST-AUD-012",
		Title:     "Auditing Not Enabled From the Start of Boot",
		Domain:    check.DomainHost,
		Severity:  check.Low,
		Category:  check.CatLogging,
		Effort:    check.EffortLow,
		CVSS:      lowAudit,
		Summary:   "Checks that the kernel was started with audit=1 and an audit backlog of at least 8192 records.",
		Rationale: "auditd is one of many services started during boot. Without audit=1 on the kernel command line, everything that runs before it is never audited, which is where a boot-time implant would act. The backlog is the queue that holds records until auditd collects them; the default of 64 overflows during a busy boot and those records are lost.",
		Detection: "Reads /proc/cmdline. Fails when audit=1 is absent (or audit=0 is present), and when audit_backlog_limit is absent or below 8192. Skipped when auditd is not installed (/etc/audit is missing).",
		Fix:       "Add  audit=1 audit_backlog_limit=8192  to GRUB_CMDLINE_LINUX in /etc/default/grub, regenerate the boot configuration (update-grub, or grub2-mkconfig -o /boot/grub2/grub.cfg; on the RHEL family  grubby --update-kernel=ALL --args='audit=1 audit_backlog_limit=8192') and reboot.",
		Verify:    "cat /proc/cmdline  shows audit=1 and audit_backlog_limit=8192 or more.",
		Refs:      []check.Ref{refKernelArgs, refCISBenchmarks},
		Standards: check.Standards{CWE: []string{"CWE-778"}, NIST: []string{"AU-3", "AU-12", "AU-14(1)"}, CISTopic: "Auditing for processes that start before auditd (CIS Controls v8.1 8.5)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			if !exists(s, "/etc/audit") {
				return []check.Result{check.SkipR("/proc/cmdline", "auditd is not installed (/etc/audit is missing); see HOST-LOG-002")}
			}
			text, st := readState(ctx, s, "/proc/cmdline")
			if st != fileRead {
				return []check.Result{check.IncompleteR("/proc/cmdline", "The kernel command line could not be read")}
			}
			audit, backlog := "", ""
			for _, a := range strings.Fields(text) {
				if v, ok := strings.CutPrefix(a, "audit="); ok {
					audit = v
				}
				if v, ok := strings.CutPrefix(a, "audit_backlog_limit="); ok {
					backlog = v
				}
			}
			var bad []string
			if audit != "1" {
				if audit == "" {
					bad = append(bad, "audit=1 is not on the kernel command line")
				} else {
					bad = append(bad, "audit="+audit+" (should be audit=1)")
				}
			}
			if n, err := strconv.Atoi(backlog); backlog == "" {
				bad = append(bad, "audit_backlog_limit is not set (kernel default 64)")
			} else if err != nil || n < 8192 {
				bad = append(bad, "audit_backlog_limit="+backlog+" (should be 8192 or more)")
			}
			if len(bad) > 0 {
				return []check.Result{check.FailR("/proc/cmdline", "Early boot is not audited or the audit backlog is too small", bad...)}
			}
			return []check.Result{check.PassR("/proc/cmdline", "audit=1 and audit_backlog_limit="+backlog+" are set")}
		},
	})

	auditRuleCheck("HOST-AUD-013", "Permission, Deletion, Mount and Failed Access Events Not Audited", lowAudit, check.Low,
		"Checks that the audit rules also record permission and ownership changes, file deletions and renames, mounts, failed attempts to open files and changes to the host name or hosts file.",
		"The basic rule set says who logged in and who changed an account. It does not say who made a file world-readable, deleted the evidence, mounted a disk to copy data, kept trying files they had no right to open, or repointed a host name. These are the events an investigator looks for first after an intrusion.",
		"Reads the audit rule files and requires rules that are not of the never type on: chmod, fchmod, fchmodat, chown, fchown, lchown, fchownat and setxattr (permission and ownership changes); unlink, unlinkat, rename and renameat (deletions); mount; a rule with -F exit=-EACCES and one with -F exit=-EPERM (failed access); sethostname and setdomainname, and a write watch on /etc/hosts (network identity).",
		"Add to /etc/audit/rules.d/60-extended.rules, each line once with arch=b64 and once with arch=b32:  -a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,chown,fchown,lchown,fchownat,setxattr -F auid>=1000 -F auid!=unset -k perm_mod ;  -a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete ;  -a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts ;  -a always,exit -F arch=b64 -S open,openat,creat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access  and the same line with -F exit=-EPERM ;  -a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale ;  -w /etc/hosts -p wa -k system-locale . Then run  augenrules --load . Caution: on arm64 leave out chmod, chown, lchown, unlink, rename, open and creat, which that architecture does not have.",
		"auditctl -l | grep -E 'perm_mod|delete|mounts|access|system-locale'",
		"Audit permission changes, deletions, mounts and failed access (CIS Controls v8.1 8.5)", []string{"AU-2", "AU-3", "AU-12"},
		func(lines []string) []string {
			var m []string
			// arm64 has only the *at forms, so either form of a pair counts.
			for _, group := range [][]string{{"chmod", "fchmodat"}, {"fchmod"}, {"chown", "fchownat"}, {"fchown"}, {"setxattr"}, {"unlink", "unlinkat"}, {"rename", "renameat", "renameat2"}, {"mount"}, {"sethostname"}, {"setdomainname"}} {
				ok := false
				for _, sc := range group {
					ok = ok || ruleSyscall(lines, sc)
				}
				if !ok {
					m = append(m, "no rule for system call "+strings.Join(group, " or "))
				}
			}
			for _, code := range []string{"-EACCES", "-EPERM"} {
				found := false
				for _, l := range lines {
					f := strings.Fields(l)
					if auditNeverRule(f) {
						continue
					}
					for _, t := range f {
						found = found || t == "exit="+code
					}
				}
				if !found {
					m = append(m, "no rule for failed access (-F exit="+code+")")
				}
			}
			if !ruleWatches(lines, "/etc/hosts") {
				m = append(m, "no watch on /etc/hosts")
			}
			return m
		})

	check.Register(&check.Check{
		ID:        "HOST-BOOT-010",
		Title:     "Rescue Shell Without a Password or Ctrl+Alt+Del Reboot Active",
		Domain:    check.DomainHost,
		Severity:  check.Medium,
		Category:  check.CatIdentity,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks that rescue and emergency mode ask for the root password, and that pressing Ctrl+Alt+Del on the console does not reboot the server.",
		Rationale: "Rescue and emergency mode give a root shell on the console. systemd starts that shell through sulogin, which asks for the root password; a unit changed to start a plain shell, or told to skip the password, hands root to anyone at the keyboard or the remote console. Ctrl+Alt+Del reboots the machine without any login, which is both an outage and the first step towards reaching rescue mode.",
		Detection: "Reads rescue.service and emergency.service from the systemd unit folders with their drop-ins and fails when the ExecStart in force does not run sulogin, or when the unit sets SYSTEMD_SULOGIN_FORCE to a true value (which opens the shell without a password). For Ctrl+Alt+Del it stats /etc/systemd/system/ctrl-alt-del.target (a link to /dev/null or an empty file is masked) and otherwise asks  systemctl is-enabled ctrl-alt-del.target ; any answer other than masked fails. Skipped on machines without systemd unit folders.",
		Fix:       "Remove the drop-in or local copy that changes rescue.service or emergency.service (systemctl revert rescue.service emergency.service) so the packaged units, which run sulogin, apply, and remove any SYSTEMD_SULOGIN_FORCE setting. Then  systemctl mask ctrl-alt-del.target . Caution: make sure the root account has a known password or another recovery path before you rely on rescue mode.",
		Verify:    "systemctl cat rescue.service emergency.service | grep -E 'ExecStart|SULOGIN'  shows sulogin and no SYSTEMD_SULOGIN_FORCE;  systemctl is-enabled ctrl-alt-del.target  prints masked.",
		Refs:      []check.Ref{refSystemdSpecial, refCISBenchmarks},
		Standards: check.Standards{CWE: []string{"CWE-306"}, NIST: []string{"AC-3", "IA-2", "AC-6"}, CISTopic: "Authentication for single user mode and Ctrl+Alt+Del (CIS Controls v8.1 4.1)"},
		Run: check.Careful(func(ctx context.Context, s sys.System) []check.Result {
			var bad, ev []string
			judged, incomplete := 0, false
			for _, unit := range []string{"rescue.service", "emergency.service"} {
				execs, found, unread := unitSettings(ctx, s, unit, "ExecStart")
				if !found {
					continue
				}
				if unread {
					incomplete = true
					continue
				}
				judged++
				envs, _, _ := unitSettings(ctx, s, unit, "Environment")
				switch {
				case len(execs) == 0 || !strings.Contains(strings.Join(execs, " "), "sulogin"):
					bad = append(bad, unit+" does not start sulogin, so its root shell asks for no password")
				case sulogForce(envs):
					bad = append(bad, unit+" sets SYSTEMD_SULOGIN_FORCE, which opens the root shell without a password")
				default:
					ev = append(ev, unit+" runs sulogin")
				}
			}
			systemd := judged > 0 || incomplete
			for _, d := range systemdUnitDirs[1:] {
				systemd = systemd || exists(s, d)
			}
			if !systemd {
				return []check.Result{check.SkipR("systemd", "No systemd unit folder was found")}
			}
			if unitMasked(ctx, s, "ctrl-alt-del.target") {
				ev = append(ev, "ctrl-alt-del.target is masked")
			} else {
				out, err := s.Run(ctx, "systemctl", "is-enabled", "ctrl-alt-del.target")
				switch state := strings.TrimSpace(out); {
				case state == "masked" || state == "masked-runtime":
					ev = append(ev, "ctrl-alt-del.target is "+state)
				case state == "" && err != nil && judged == 0:
					incomplete = true
				default:
					bad = append(bad, "ctrl-alt-del.target is not masked, so Ctrl+Alt+Del on the console reboots the server")
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("systemd", "The console gives a root shell or a reboot without a password", append(bad, ev...)...)}
			case incomplete:
				return []check.Result{check.IncompleteR("systemd", "The rescue units or the state of ctrl-alt-del.target could not be read", ev...)}
			}
			return []check.Result{check.PassR("systemd", "Rescue and emergency mode ask for the root password and Ctrl+Alt+Del is masked", ev...)}
		}),
	})

	check.Register(&check.Check{
		ID:        "HOST-MAC-002",
		Title:     "Access Control Not Enforcing After Reboot or Profiles in Complain Mode",
		Domain:    check.DomainHost,
		Severity:  check.Medium,
		Category:  check.CatConfig,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L",
		Summary:   "Checks that SELinux is set to enforcing in its configuration file, and that no loaded AppArmor profile is in complain mode.",
		Rationale: "HOST-MAC-001 reads the state right now. SELinux set to permissive or disabled in /etc/selinux/config comes back that way after the next reboot even if it is enforcing today, and permissive only logs what it would have blocked. An AppArmor profile in complain mode does the same for one program: the service looks confined in the profile list but is not.",
		Detection: "Reads /etc/selinux/config and fails when SELINUX is permissive or disabled. Reads /sys/kernel/security/apparmor/profiles and fails when any loaded profile is in complain mode, naming up to ten. Skipped when neither file exists; a file that exists but cannot be read makes the result incomplete.",
		Fix:       "SELinux: set  SELINUX=enforcing  in /etc/selinux/config; when coming from disabled, run  touch /.autorelabel  and reboot, and review the denials in permissive mode first (ausearch -m avc) so that services keep working. AppArmor:  aa-enforce /etc/apparmor.d/<profile>  for each listed profile after reviewing its log entries.",
		Verify:    "grep '^SELINUX=' /etc/selinux/config  shows enforcing;  aa-status  shows 0 profiles in complain mode.",
		Refs:      []check.Ref{refLSMDocs, refCISBenchmarks},
		Standards: check.Standards{CWE: []string{"CWE-1188", "CWE-250"}, NIST: []string{"AC-3(3)", "AC-6", "CM-6"}, CISTopic: "Mandatory access control stays enforcing (CIS Controls v8.1 4.1)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			var bad, ev []string
			seen, incomplete := 0, false
			switch text, st := readState(ctx, s, "/etc/selinux/config"); st {
			case fileUnreadable:
				incomplete = true
			case fileRead:
				seen++
				mode := ""
				for _, l := range activeLines(text) {
					if k, v, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == "SELINUX" {
						mode = strings.ToLower(strings.TrimSpace(v))
					}
				}
				switch mode {
				case "enforcing":
					ev = append(ev, "/etc/selinux/config: SELINUX=enforcing")
				case "":
					bad = append(bad, "/etc/selinux/config has no SELINUX= line")
				default:
					bad = append(bad, "/etc/selinux/config: SELINUX="+mode+" (not enforcing after the next reboot)")
				}
			}
			switch text, st := readState(ctx, s, apparmorProfilesPath); st {
			case fileUnreadable:
				incomplete = true
			case fileRead:
				seen++
				var complain []string
				total := 0
				for _, l := range strings.Split(text, "\n") {
					l = strings.TrimSpace(l)
					if l == "" {
						continue
					}
					total++
					if name, ok := strings.CutSuffix(l, " (complain)"); ok {
						complain = append(complain, name)
					}
				}
				sort.Strings(complain)
				if n := len(complain); n > 0 {
					shown := complain
					if n > 10 {
						shown = complain[:10]
					}
					bad = append(bad, fmt.Sprintf("%d of %d AppArmor profile(s) in complain mode: %s", n, total, strings.Join(shown, ", ")))
				} else {
					ev = append(ev, fmt.Sprintf("no AppArmor profile in complain mode (%d loaded)", total))
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("mac", "Access control is not fully enforcing", append(bad, ev...)...)}
			case incomplete:
				return []check.Result{check.IncompleteR("mac", "The SELinux configuration or the AppArmor profile list could not be read (run as root for this check)")}
			case seen == 0:
				return []check.Result{check.SkipR("mac", "Neither /etc/selinux/config nor the AppArmor profile list is present; see HOST-MAC-001")}
			}
			return []check.Result{check.PassR("mac", "The access control configuration is enforcing", ev...)}
		},
	})

	check.Register(&check.Check{
		ID:        "HOST-CRYPTO-001",
		Title:     "System-Wide Crypto Policy Allows Legacy Algorithms",
		Domain:    check.DomainHost,
		Severity:  check.Medium,
		Category:  check.CatCrypto,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "Checks the system-wide cryptographic policy on RHEL family and Fedora systems for LEGACY, a subpolicy that accepts SHA-1 signatures, or the AD-SUPPORT-LEGACY subpolicy, which turns RC4 and MD5 back on for Kerberos.",
		Rationale: "On these systems one policy sets the algorithms that OpenSSL, GnuTLS, OpenSSH, Kerberos and others accept. LEGACY, or adding the SHA1 subpolicy, turns back on TLS 1.0 and 1.1, 3DES and SHA-1 signatures for every service at once, usually to keep one old client working. SHA-1 collisions are practical, so a signature made with it no longer proves who signed.",
		Detection: "Reads the policy name from /etc/crypto-policies/config and, where present, the applied policy from /etc/crypto-policies/state/current. Fails when either is LEGACY or carries the SHA1 or AD-SUPPORT-LEGACY subpolicy (for example DEFAULT:SHA1), and when the two differ (the configured policy was not applied). Skipped when the files do not exist, as on Debian and Ubuntu.",
		Fix:       "Run  update-crypto-policies --set DEFAULT  (or FUTURE, or FIPS where required) and restart the affected services or reboot. Caution: find the old client or server that needed the weaker policy first and upgrade it, or give that one service a narrow exception, because the change applies to every program on the machine.",
		Verify:    "update-crypto-policies --show  prints DEFAULT, FUTURE or FIPS without :SHA1 or :AD-SUPPORT-LEGACY.",
		Refs:      []check.Ref{refCryptoPolicies, refUpdateCryptoPol, {Title: "NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths", URL: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"}},
		Standards: check.Standards{CWE: []string{"CWE-327", "CWE-328"}, OWASP: []string{"A04:2025"}, NIST: []string{"SC-13", "SC-8", "CM-6"}, CISTopic: "System-wide crypto policy is not legacy"},
		Run: check.Careful(func(ctx context.Context, s sys.System) []check.Result {
			const cfgPath, curPath = "/etc/crypto-policies/config", "/etc/crypto-policies/state/current"
			cfgText, cst := readState(ctx, s, cfgPath)
			curText, ust := readState(ctx, s, curPath)
			if cst == fileMissing && ust == fileMissing {
				return []check.Result{check.SkipR("crypto-policies", "This system has no system-wide crypto policy (/etc/crypto-policies is absent)")}
			}
			cfg, cur := firstActiveLine(cfgText), firstActiveLine(curText)
			var bad, ev []string
			for _, p := range [][2]string{{cfgPath, cfg}, {curPath, cur}} {
				if p[1] == "" {
					continue
				}
				if why := cryptoPolicyIssue(p[1]); why != "" {
					bad = append(bad, path.Base(p[0])+": "+p[1]+" ("+why+")")
				} else {
					ev = append(ev, path.Base(p[0])+": "+p[1])
				}
			}
			if cfg != "" && cur != "" && !strings.EqualFold(cfg, cur) {
				bad = append(bad, "configured policy "+cfg+" differs from the applied policy "+cur+" (run update-crypto-policies)")
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("crypto-policies", "The system-wide crypto policy allows legacy algorithms or was not applied", append(bad, ev...)...)}
			case cfg == "" && cur == "":
				return []check.Result{check.IncompleteR("crypto-policies", "The crypto policy files exist but no policy name could be read")}
			}
			return []check.Result{check.PassR("crypto-policies", "The system-wide crypto policy does not allow legacy algorithms", ev...)}
		}),
	})
}

// sulogForce reports SYSTEMD_SULOGIN_FORCE set to a true value in a unit's
// Environment lines.
func sulogForce(envs []string) bool {
	for _, e := range envs {
		for _, tok := range strings.Fields(strings.ReplaceAll(e, `"`, "")) {
			if v, ok := strings.CutPrefix(tok, "SYSTEMD_SULOGIN_FORCE="); ok {
				switch strings.ToLower(v) {
				case "1", "yes", "true", "on":
					return true
				}
			}
		}
	}
	return false
}
