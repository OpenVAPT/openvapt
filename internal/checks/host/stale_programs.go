package host

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// staleEvidence writes one line for each program: its process numbers and the
// replaced files it still runs. Programs keep the order of their first process.
func staleEvidence(stale []collect.StaleProcess) []string {
	type group struct {
		pids  []string
		files []string
		seen  map[string]bool
		more  bool
	}
	groups := map[string]*group{}
	var names []string
	for _, p := range stale {
		g := groups[p.Name()]
		if g == nil {
			g = &group{seen: map[string]bool{}}
			groups[p.Name()] = g
			names = append(names, p.Name())
		}
		g.pids = append(g.pids, fmt.Sprint(p.PID))
		for _, f := range p.Files {
			if !g.seen[f] {
				g.seen[f] = true
				g.files = append(g.files, f)
			}
		}
		g.more = g.more || p.More
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		g := groups[n]
		line := fmt.Sprintf("%s (process %s): %s", n, shortList(g.pids, 5), shortList(g.files, 4))
		if g.more {
			line += ", and others that are not counted here"
		}
		out = append(out, line)
	}
	return capLines(out, 25)
}

// shortList joins the first n items and counts the rest.
func shortList(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:n], ", "), len(items)-n)
}

// capLines keeps the first n evidence lines and counts the rest.
func capLines(lines []string, n int) []string {
	if len(lines) <= n {
		return lines
	}
	return append(slices.Clone(lines[:n]), fmt.Sprintf("... and %d more", len(lines)-n))
}

func init() {
	check.Register(&check.Check{
		ID: "HOST-PKG-008", Title: "Programs Still Running Replaced Files After an Update", Domain: check.DomainHost,
		Severity: check.Medium, Category: check.CatPatch, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
		Summary:   "Looks for running programs whose own file, or a library they loaded, was replaced or deleted since they started.",
		Rationale: "An update replaces files on disk, but a program that is already running keeps the old code in memory until it is restarted. A web server can therefore stay open to a flaw in OpenSSL for months after the fix was installed, while every package list says that the server is up to date.",
		Detection: "For each running process reads the link /proc/<pid>/exe and the list of loaded files /proc/<pid>/maps, and reports files that the kernel marks as deleted, that are loaded as program code, and that lie in the folders where packages install programs and libraries (/usr/bin, /usr/sbin, /usr/lib, /usr/lib64, /usr/libexec and their short forms). Deleted data files, shared memory and memory-only files are not counted. This check does not read the command line, environment or memory of a process. A program in a container on this machine is included, with the path as it is inside the container. Reading the processes of other accounts needs root; without it the result is incomplete.",
		Fix:       "Restart each listed service in a quiet hour:  systemctl restart <unit>  (systemctl status <pid>  names the unit). When systemd, dbus or the C library itself is listed, or many programs are, plan a reboot instead. For a container, pull the new image and create the container again. To have this done after each update, install needrestart (Debian and Ubuntu) or use  dnf needs-restarting  (RHEL family).",
		Verify:    "As root:  grep -lE ' [r-][w-]xp .* /(usr/)?(s?bin|lib[^/]*)/.* [(]deleted[)]$' /proc/[0-9]*/maps  prints nothing.",
		Refs: []check.Ref{
			{Title: "proc_pid_maps(5), Linux man-pages", URL: "https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html"},
			{Title: "needrestart(1), Debian manual pages", URL: "https://manpages.debian.org/stable/needrestart/needrestart.1.en.html"},
			refNIST80040,
		},
		Standards: check.Standards{CWE: []string{"CWE-1395"}, OWASP: []string{"A03:2025"}, NIST: []string{"SI-2", "CM-8"}, CISTopic: "Updates take effect (CIS Controls v8.1 7.3, 7.4)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			stale, seen, gap := collect.StaleProcesses(ctx, s)
			if len(stale) > 0 {
				ev := staleEvidence(stale)
				if gap != "" {
					ev = append(ev, "not every process was read: "+gap)
				}
				return []check.Result{check.FailR("processes", fmt.Sprintf("%d process(es) still run program files that were replaced or deleted", len(stale)), ev...)}
			}
			if gap != "" {
				return []check.Result{check.IncompleteR("processes", fmt.Sprintf("Nothing found in the %d process(es) that could be read, but not every process could be. Run the scan as root", seen), gap)}
			}
			return []check.Result{check.PassR("processes", fmt.Sprintf("None of %d running process(es) uses a replaced or deleted program file", seen))}
		},
	})
}
