package collect

import "github.com/openvapt/openvapt/internal/sys"

// conditionalOps lists the operations in this package that run only when
// something read earlier allows them. A dry run reads nothing and never
// reaches them, so it prints this list instead. A test compares the list
// with the paths in the source and with what the checks do on the labs.
var conditionalOps = []sys.Planned{
	{Kind: "link", When: "the process is running; the target is not opened", What: []string{"/proc/*/exe", "/proc/*/fd/*"}},
	{Kind: "glob", When: "the process is running", What: []string{"/proc/*/fd/*"}},
	{Kind: "read", When: "the process is running; only the paths of replaced or deleted program files are kept", What: []string{"/proc/*/maps"}},
	{Kind: "read", When: "a web or mail server is judged for the lowest TLS version it allows", What: opensslRoots},
	{Kind: "run", When: "/etc/os-release names Red Hat Enterprise Linux, AlmaLinux or Rocky Linux and a check compares installed packages with the vulnerability snapshot", What: []string{
		"rpm -qa --qf %{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n",
	}},
	{Kind: "run", When: "/etc/os-release names a SUSE Linux Enterprise, SUSE Linux Micro or openSUSE Leap release and a check compares installed packages with the vulnerability snapshot", What: []string{
		"rpm -qa --qf %{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n",
	}},
	{Kind: "stat", When: "the vulnerability snapshot in this build holds advisory data", What: appRoots},
	{Kind: "glob", When: "the vulnerability snapshot in this build holds advisory data", What: []string{
		layerBase + "/*/diff/var/lib/dpkg/status", layerBase + "/*/diff/lib/apk/db/installed",
	}},
	{Kind: "glob", When: "an image layer under " + layerBase + " holds a package database", What: []string{
		layerBase + "/*/diff/etc/os-release", layerBase + "/*/diff/usr/lib/os-release",
	}},
}

// PlanConditional tells a dry run about conditionalOps.
func PlanConditional(s sys.System) { sys.PlanAll(s, conditionalOps) }
