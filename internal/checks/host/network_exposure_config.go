package host

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// Checks on settings that let another machine reach into this one: a syslog
// daemon that accepts messages from the network, network file shares mounted
// with setuid programs allowed, and package downloads with their freshness or
// TLS checks switched off. They read files other checks here already read.

var (
	rsyslogInput     = regexp.MustCompile(`(?is)input\s*\(([^)]*)\)`)
	rsyslogNetType   = regexp.MustCompile(`(?i)type\s*=\s*"im(udp|tcp|ptcp|relp)"`)
	rsyslogPort      = regexp.MustCompile(`(?i)port\s*=\s*"(\d+)"`)
	rsyslogLegacy    = regexp.MustCompile(`(?im)^\s*\$(UDPServerRun|InputTCPServerRun|InputPTCPServerRun|InputRELPServerRun)\s+(\d+)`)
	rsyslogPeerAuth  = regexp.MustCompile(`(?i)(authmode\s*=\s*"x509/(name|fingerprint)"|\$InputTCPServerStreamDriverAuthMode\s+x509/(name|fingerprint)|tls\.authmode\s*=\s*"(name|fingerprint)")`)
	syslogNGSource   = regexp.MustCompile(`(?is)\bsource\s+[\w.-]+\s*\{(.*?)\}\s*;`)
	syslogNGNetwork  = regexp.MustCompile(`(?i)\b(network|syslog|udp6?|tcp6?)\s*\(`)
	syslogNGPort     = regexp.MustCompile(`(?i)\bport\s*\(\s*"?(\d+)"?\s*\)`)
	syslogNGPeerAuth = regexp.MustCompile(`(?i)peer-verify\s*\(\s*"?(required-trusted|yes)`)
)

// syslogReceivers returns the ports on which the syslog configuration accepts
// messages from the network, each with whether senders must show a
// certificate. The text must have its comments removed.
func syslogReceivers(path, text string) map[int]bool {
	out := map[int]bool{}
	add := func(port string, auth bool) {
		if n, err := strconv.Atoi(port); err == nil && n > 0 {
			old, seen := out[n]
			out[n] = auth && (!seen || old)
		}
	}
	if strings.Contains(path, "syslog-ng") {
		for _, m := range syslogNGSource.FindAllStringSubmatch(text, -1) {
			if !syslogNGNetwork.MatchString(m[1]) {
				continue
			}
			auth := syslogNGPeerAuth.MatchString(m[1])
			ports := syslogNGPort.FindAllStringSubmatch(m[1], -1)
			for _, p := range ports {
				add(p[1], auth)
			}
			if len(ports) == 0 {
				add("514", auth)
				add("601", auth)
			}
		}
		return out
	}
	auth := rsyslogPeerAuth.MatchString(text)
	for _, m := range rsyslogInput.FindAllStringSubmatch(text, -1) {
		t := rsyslogNetType.FindStringSubmatch(m[1])
		if t == nil {
			continue
		}
		port := "514"
		if p := rsyslogPort.FindStringSubmatch(m[1]); p != nil {
			port = p[1]
		}
		// UDP has no certificate, whatever the module settings say.
		add(port, auth && !strings.EqualFold(t[1], "udp"))
	}
	for _, m := range rsyslogLegacy.FindAllStringSubmatch(text, -1) {
		add(m[2], auth && !strings.EqualFold(m[1], "UDPServerRun"))
	}
	return out
}

// networkFilesystems are file system types whose content another machine
// controls.
var networkFilesystems = nameSet("nfs nfs4 cifs smb3 smbfs ceph glusterfs fuse.glusterfs fuse.sshfs fuse.s3fs fuse.rclone afs 9p lustre beegfs")

// aptWeakOption matches apt settings that switch off a check on what is
// downloaded, other than the signature checks HOST-PKG-002 judges.
var (
	aptWeakFalse = regexp.MustCompile(`(?i)\b(Check-Valid-Until|Check-Date|Verify-Peer|Verify-Host)\s*"?(false|no|off|0)"?\s*;?`)
	aptWeakTrue  = regexp.MustCompile(`(?i)\b(AllowWeakRepositories|AllowDowngradeToInsecureRepositories)\s*"?(true|yes|on|1)"?\s*;?`)
	aptSourceOff = regexp.MustCompile(`(?i)\b(check-valid-until|check-date|allow-weak|allow-downgrade-to-insecure)\s*[=:]\s*(no|false|yes|true)\b`)
)

func aptSourceWeak(l string) string {
	m := aptSourceOff.FindStringSubmatch(l)
	if m == nil {
		return ""
	}
	name, val := strings.ToLower(m[1]), strings.ToLower(m[2])
	off := val == "no" || val == "false"
	if strings.HasPrefix(name, "check-") == off {
		return name + "=" + val
	}
	return ""
}

func init() {
	check.Register(&check.Check{
		ID: "HOST-LOG-005", Title: "Log Service Accepts Messages From Any Machine", Domain: check.DomainHost,
		Severity: check.Low, Category: check.CatLogging, Effort: check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
		Summary:   "Checks whether rsyslog or syslog-ng takes log messages from the network without asking the sender for a certificate.",
		Rationale: "Plain syslog has no login. Whoever can reach the port can write false entries that look like they came from another server, hide real events among thousands of invented ones, or fill the disk. A server that is not the log collector does not need the port at all.",
		Detection: "Reads /etc/rsyslog.conf, /etc/rsyslog.d/*.conf, /etc/syslog-ng/syslog-ng.conf and /etc/syslog-ng/conf.d/*.conf for UDP, TCP or RELP inputs, and compares their ports with the listening sockets in /proc/net. Reports a port that is configured and listening on an address other than loopback, unless the configuration asks the senders for a verified certificate. The host firewall is not considered: see NET-FW-006 for what it lets through.",
		Fix:       "If this server does not collect logs for others, remove the imudp, imtcp or imrelp input (or the network source in syslog-ng) and restart the service. If it does, accept TLS only with verified client certificates (StreamDriver.AuthMode=\"x509/name\" with a list of permitted peers), and allow only the sending servers in the firewall.",
		Verify:    "ss -lntup | grep -E ':(514|601|6514) '",
		Refs:      []check.Ref{{Title: "rsyslog documentation, imtcp: TCP Syslog Input Module", URL: "https://www.rsyslog.com/doc/configuration/modules/imtcp.html"}, refNIST80092},
		Standards: check.Standards{CWE: []string{"CWE-306", "CWE-117"}, OWASP: []string{"A09:2025"}, NIST: []string{"AU-9", "SC-8", "CM-7"}, CISTopic: "rsyslog is not configured to receive logs from a remote client"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			files, unreadable := readAll(ctx, s, "/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf", "/etc/syslog-ng/syslog-ng.conf", "/etc/syslog-ng/conf.d/*.conf")
			if len(files) == 0 && len(unreadable) == 0 {
				return []check.Result{check.SkipR("syslog", "rsyslog and syslog-ng are not configured on this machine")}
			}
			// rsyslog reads its files as one text, so a setting in one file
			// applies to an input in another.
			joined := map[string]string{}
			for _, f := range files {
				kind := "rsyslog"
				if strings.Contains(f.Path, "syslog-ng") {
					kind = "syslog-ng"
				}
				joined[kind] += strings.Join(activeLines(f.Text), "\n") + "\n"
			}
			ports := map[int]bool{}
			for kind, text := range joined {
				for p, auth := range syslogReceivers(kind, text) {
					ports[p] = auth
				}
			}
			ls, err := collect.Listeners(s)
			var bad []string
			for _, l := range ls {
				if auth, ok := ports[l.Port]; ok && !auth && l.Public() {
					bad = append(bad, "accepts log messages on "+l.String()+" without a verified certificate")
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("syslog", "The log service accepts messages from the network", bad...)}
			case len(unreadable) > 0:
				return []check.Result{check.IncompleteR("syslog", "Some logging configuration could not be read", unreadable...)}
			case err != nil && len(ports) > 0:
				return []check.Result{check.IncompleteR("syslog", "A network input is configured, but the listening sockets could not be read")}
			case len(ports) > 0:
				return []check.Result{check.PassR("syslog", "Network inputs are limited to this machine, not listening, or ask the sender for a certificate")}
			}
			return []check.Result{check.PassR("syslog", "No network input is configured")}
		},
	})

	check.Register(&check.Check{
		ID: "HOST-FS-025", Title: "Network Shares Mounted Without nosuid or nodev", Domain: check.DomainHost,
		Severity: check.Medium, Category: check.CatAccess, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks that file shares from other machines are mounted so that setuid programs and device files on them have no effect.",
		Rationale: "Whoever controls the file server, or another machine that may write to the share, controls the files on it. Without nosuid they can place a program there that runs as root on this machine, and without nodev a device file that opens the disk.",
		Detection: "Reads /proc/mounts and reports file systems of a network type (NFS, SMB, Ceph, GlusterFS, SSHFS and similar) whose options lack nosuid or nodev. Shares that Kubernetes or Docker mounted under /var/lib/kubelet or /var/lib/docker are left out, because their options are set in the workload.",
		Fix:       "Add  nosuid,nodev  (and noexec where no program should run from the share) to the entry in /etc/fstab or the systemd mount unit, then  mount -o remount <mount point>  or unmount and mount it again when nothing uses it.",
		Verify:    "findmnt -t nfs,nfs4,cifs,ceph,fuse.sshfs -o TARGET,OPTIONS  shows nosuid and nodev on every line.",
		Refs:      []check.Ref{{Title: "mount(8), Linux man-pages", URL: "https://man7.org/linux/man-pages/man8/mount.8.html"}, {Title: "nfs(5), Linux man-pages", URL: "https://man7.org/linux/man-pages/man5/nfs.5.html"}},
		Standards: check.Standards{CWE: []string{"CWE-250", "CWE-732"}, NIST: []string{"AC-6", "CM-6", "CM-7"}, CISTopic: "Mount options nosuid and nodev"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			text, complete, ok := readText(ctx, s, "/proc/mounts")
			if !ok || !complete {
				return []check.Result{check.IncompleteR("/proc/mounts", "The mounted file systems could not be read")}
			}
			var bad []string
			seen := 0
			for _, line := range strings.Split(text, "\n") {
				f := strings.Fields(line)
				if len(f) < 4 || !networkFilesystems[f[2]] || strings.HasPrefix(f[1], "/var/lib/kubelet/") || strings.HasPrefix(f[1], "/var/lib/docker/") {
					continue
				}
				seen++
				var miss []string
				for _, o := range []string{"nosuid", "nodev"} {
					if !hasOpt(f[3], o) {
						miss = append(miss, o)
					}
				}
				if len(miss) > 0 {
					bad = append(bad, f[1]+" ("+f[2]+") lacks "+strings.Join(miss, " and "))
				}
			}
			switch {
			case len(bad) > 0:
				sort.Strings(bad)
				return []check.Result{check.FailR("/proc/mounts", "Network shares can bring setuid programs or devices", bad...)}
			case seen == 0:
				return []check.Result{check.SkipR("/proc/mounts", "No network share is mounted")}
			}
			return []check.Result{check.PassR("/proc/mounts", fmt.Sprintf("%d network share(s) are mounted with nosuid and nodev", seen))}
		},
	})

	check.Register(&check.Check{
		ID: "HOST-PKG-007", Title: "Package Download Checks Weakened", Domain: check.DomainHost,
		Severity: check.Medium, Category: check.CatPatch, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N",
		Summary:   "Checks for apt, dnf and yum settings that accept an old package list or skip the TLS check of a repository.",
		Rationale: "A signature shows who made a package list, not that it is today's. A mirror or someone on the network path can keep serving last year's list, which is still correctly signed, so the server believes it is up to date and never gets the fix for a known flaw. apt refuses lists past their valid-until date for this reason. Turning off the TLS check opens the same door for repositories that rely on HTTPS.",
		Detection: "apt: reads /etc/apt/apt.conf, /etc/apt/apt.conf.d/* and the source lists for Check-Valid-Until or Check-Date turned off, Verify-Peer or Verify-Host turned off, and AllowWeakRepositories or AllowDowngradeToInsecureRepositories turned on, including the per-source forms. dnf and yum: reads the repository files, /etc/dnf/dnf.conf and /etc/yum.conf for sslverify turned off. Signature checks are judged by HOST-PKG-002.",
		Fix:       "Remove the setting. For a mirror you run yourself, publish a fresh Release file instead of turning the date check off, and add its certificate authority to the system store instead of turning the TLS check off. An archive of old packages (snapshot.debian.org) is the one case that needs check-valid-until=no: keep it on that single source line and off production servers.",
		Verify:    "apt-config dump | grep -iE 'valid-until|check-date|verify-|weak|downgrade' ; grep -ri sslverify /etc/yum.repos.d /etc/dnf/dnf.conf",
		Refs:      []check.Ref{{Title: "apt.conf(5), Debian manual pages", URL: "https://manpages.debian.org/stable/apt/apt.conf.5.en.html"}, refAptSecure, refDnfConf},
		Standards: check.Standards{CWE: []string{"CWE-295", "CWE-494"}, OWASP: []string{"A08:2025"}, NIST: []string{"SI-2", "SI-7", "SR-3"}, CISTopic: "Package manager repositories are configured"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			var bad []string
			src, unreadable := readAll(ctx, s, aptSourceFiles...)
			for _, f := range src {
				for _, l := range activeLines(f.Text) {
					if w := aptSourceWeak(l); w != "" {
						bad = append(bad, f.Path+": "+w)
					}
				}
			}
			conf, u := readAll(ctx, s, aptConfFiles...)
			unreadable = append(unreadable, u...)
			for _, f := range conf {
				for _, l := range activeLines(f.Text) {
					if strings.HasPrefix(l, "//") {
						continue
					}
					for _, re := range []*regexp.Regexp{aptWeakFalse, aptWeakTrue} {
						if m := re.FindStringSubmatch(l); m != nil {
							bad = append(bad, f.Path+": "+m[1]+" "+strings.ToLower(m[2]))
						}
					}
				}
			}
			repos, u := readAll(ctx, s, yumRepoFiles...)
			unreadable = append(unreadable, u...)
			for _, f := range repos {
				for _, l := range activeLines(f.Text) {
					k, v, ok := strings.Cut(l, "=")
					if ok && strings.EqualFold(strings.TrimSpace(k), "sslverify") {
						switch strings.ToLower(strings.TrimSpace(v)) {
						case "0", "false", "no", "off":
							bad = append(bad, f.Path+": sslverify="+strings.TrimSpace(v))
						}
					}
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("package repositories", "Checks on downloaded package lists are weakened", bad...)}
			case len(unreadable) > 0:
				return []check.Result{check.IncompleteR("package repositories", "Some repository files could not be read", unreadable...)}
			case len(src)+len(conf)+len(repos) == 0:
				return []check.Result{check.SkipR("package repositories", "No apt or dnf configuration found")}
			}
			return []check.Result{check.PassR("package repositories", "Freshness and TLS checks are left on")}
		},
	})

	auditRuleCheck("HOST-AUD-014", "Access Policy and Privilege Tool Use Not Audited", lowAudit, check.Low,
		"Checks that the audit rules record changes to the AppArmor or SELinux policy and the use of chcon, setfacl and usermod.",
		"AppArmor and SELinux limit what a taken-over service can do, so loosening them is an early step after an intrusion. chcon and setfacl change who may use a file without touching its ordinary permissions, and usermod adds an account to a powerful group. All four leave little trace in ordinary logs.",
		"Requires a write watch on /etc/apparmor, /etc/apparmor.d or /etc/selinux, and an execution rule for each of /usr/bin/chcon, /usr/bin/setfacl and /usr/sbin/usermod.",
		"Add to /etc/audit/rules.d/60-extended.rules:  -w /etc/apparmor.d/ -p wa -k MAC-policy  (on the RHEL family  -w /etc/selinux/ -p wa -k MAC-policy ), and one line for each program, for example  -a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng . Then run  augenrules --load .",
		"auditctl -l | grep -E 'MAC-policy|chcon|setfacl|usermod'",
		"Audit changes to mandatory access controls and use of chcon, setfacl and usermod (CIS Controls v8.1 8.5)", []string{"AU-2", "AU-12", "AC-6(9)"},
		func(lines []string) []string {
			var m []string
			if !ruleWatches(lines, "/etc/apparmor") && !ruleWatches(lines, "/etc/apparmor.d") && !ruleWatches(lines, "/etc/selinux") {
				m = append(m, "no write watch on /etc/apparmor.d or /etc/selinux")
			}
			for _, p := range []string{"/usr/bin/chcon", "/usr/bin/setfacl", "/usr/sbin/usermod"} {
				if !ruleWatchesExec(lines, p) {
					m = append(m, "no execution rule for "+p)
				}
			}
			return m
		})
}
