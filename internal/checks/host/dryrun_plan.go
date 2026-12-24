package host

import "github.com/openvapt/openvapt/internal/sys"

// conditionalOps lists the operations in this package that run only when
// something read earlier allows them. A dry run reads nothing and never
// reaches them, so it prints this list instead. A test compares the list
// with the paths in the source and with what the checks do on the labs.
var conditionalOps = []sys.Planned{
	{Kind: "stat", When: "a library folder under /usr/local is owned by root and writable by its group", What: []string{"/etc/staff-group-for-usr-local"}},
	{Kind: "glob", When: "/etc/audit exists", What: []string{"/etc/audit/rules.d/*.rules"}},
	{Kind: "read", When: "/etc/audit exists", What: []string{"/etc/audit/audit.rules"}},
	{Kind: "glob", When: "/var/log/audit exists; metadata only, the audit log is never read", What: []string{"/var/log/audit/*"}},
	{Kind: "stat", When: "cron is installed", What: []string{"/etc/cron.allow", "/etc/cron.deny"}},
	{Kind: "read", When: "/etc/passwd and /etc/group are readable", What: []string{"/etc/nsswitch.conf"}},
	{Kind: "read", When: "kernel.modules_disabled is not 1", What: []string{"/sys/module/module/parameters/sig_enforce", "/sys/kernel/security/lockdown"}},
	{Kind: "glob", When: "a file integrity tool (AIDE, Tripwire or Samhain) is installed", What: []string{
		"/etc/systemd/system/*.timer", "/etc/systemd/system/timers.target.wants/*.timer", "/usr/lib/systemd/system/*.timer", "/lib/systemd/system/*.timer",
	}},
	{Kind: "read", When: "prelink is installed", What: []string{"/etc/sysconfig/prelink", "/etc/default/prelink"}},
	{Kind: "read", When: "kernel.core_pattern hands core dumps to systemd-coredump", What: []string{"/etc/systemd/coredump.conf"}},
	{Kind: "glob", When: "kernel.core_pattern hands core dumps to systemd-coredump", What: []string{"/etc/systemd/coredump.conf.d/*.conf"}},
	{Kind: "read", When: "pam_faillock is in the PAM login stack and the option is not set there", What: []string{"/etc/security/faillock.conf"}},
	{Kind: "read", When: "the PAM password stack sets no remember option", What: []string{"/etc/security/pwhistory.conf"}},
	{Kind: "read", When: "/var/run/reboot-required exists", What: []string{"/var/run/reboot-required.pkgs"}},
	{Kind: "read", When: "a dnf-automatic or dnf5-automatic timer is active", What: []string{
		"/etc/dnf/automatic.conf", "/usr/share/dnf5/dnf5-plugins/automatic.conf", "/etc/dnf/dnf5-plugins/automatic.conf",
	}},
	{Kind: "glob", When: "a dnf5-automatic timer is active", What: []string{"/etc/dnf/automatic.conf.d/*.conf"}},
	{Kind: "read", When: "an IPv6 accept_ra parameter is not 0", What: []string{"/proc/sys/net/ipv6/conf/all/forwarding", "/proc/net/ipv6_route"}},
	{Kind: "stat", When: "net.ipv4.ip_forward is not 0", What: containerMarkers},
	{Kind: "glob", When: "the matching /proc/sys/net/ipv4/conf/all/ parameter is readable", What: []string{
		"/proc/sys/net/ipv4/conf/*/accept_redirects", "/proc/sys/net/ipv4/conf/*/rp_filter", "/proc/sys/net/ipv4/conf/*/log_martians",
	}},
	{Kind: "glob", When: "a package database or /etc/systemd/system is readable", What: []string{"/etc/systemd/system/*.wants/*"}},
	{Kind: "read", When: "a container or Compose file on this machine names an image", What: []string{"/etc/containers/policy.json"}},
	{Kind: "read", When: "the hostconfig.json file beside it was read", What: []string{"/var/lib/docker/containers/*/config.v2.json"}},
	{Kind: "stat", When: "the walk of the folder finds nothing", What: programRoots},
	{Kind: "glob", When: "polkit is installed", What: []string{
		polkitEtc + "/rules.d/*.rules", polkitShare + "/rules.d/*.rules", polkitPkla + "/*", polkitPkla + "/*/*.pkla",
	}},
	{Kind: "walk", When: "polkit is installed; names and metadata only", What: []string{polkitEtc + "/rules.d", polkitShare + "/rules.d", polkitPkla, polkitPkla + "/*"}},
	{Kind: "stat", When: "polkit is installed", What: []string{polkitEtc + "/rules.d", polkitShare + "/rules.d", polkitPkla, polkitEtc + "/localauthority.conf.d"}},
	{Kind: "read", When: "sshd offers a Diffie-Hellman group exchange method, or its methods are unknown", What: []string{moduliFile}},
	{Kind: "run", When: "a check needs the installed package list", What: []string{"rpm -qa --qf %{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"}},
}

// PlanConditional tells a dry run about conditionalOps.
func PlanConditional(s sys.System) { sys.PlanAll(s, conditionalOps) }
