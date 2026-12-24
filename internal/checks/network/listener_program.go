package network

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// program names the program behind a listener for the evidence, or returns
// "" when the scan could not see it.
func program(l collect.Listener, owners map[string][]collect.Process) string {
	if ps := l.Owners(owners); len(ps) > 0 {
		return ", program " + ps[0].Name()
	}
	return ""
}

// sharedTempDirs are writable by every account on a standard system.
var sharedTempDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

// programFileIssue says what is wrong with the file of a running program, or
// "". A replaced file in a package folder is what an update leaves behind,
// and HOST-PKG-008 reports it.
func programFileIssue(p collect.Process) string {
	switch {
	case strings.HasPrefix(p.Exe, "/memfd:"):
		return "runs from memory only, with no program file on disk"
	case slices.ContainsFunc(sharedTempDirs, func(d string) bool { return strings.HasPrefix(p.Exe, d) }):
		return "was started from a shared temporary folder (/tmp, /var/tmp or /dev/shm)"
	case p.Deleted && !collect.InPackageDir(p.Exe):
		return "runs from a file that was deleted or replaced: " + p.Exe
	}
	return ""
}

func init() {
	check.Register(&check.Check{
		ID:        "NET-LSN-002",
		Title:     "Network Service Running From a Deleted or Temporary File",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		Category:  check.CatExposure,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
		Summary:   "Checks the program behind every network-reachable port for a program file that was deleted, exists in memory only, or lies in a shared temporary folder.",
		Rationale: "The program behind an open port should be one you can find on disk, check and update. A deleted or memory-only file cannot be compared with its package, and any account may put files into /tmp. An update that was never followed by a restart leaves this trace, and so does a program that somebody planted.",
		Detection: "Takes the network-reachable sockets from /proc/net and finds the processes that hold them open from the links in /proc/<pid>/fd, then reads the link /proc/<pid>/exe of each. Fails when that link names a memory-only file, a file in /tmp, /var/tmp or /dev/shm, or a deleted file outside the package folders (HOST-PKG-008 covers replaced files inside them). A path is shown as the process sees it, so for a process in a container it is a path in that container. This check does not read the command line, environment or memory of a process. A port that no program holds, such as one of the kernel itself (NFS, WireGuard), is noted and not judged. When some processes cannot be read, as in a scan without root, the result is incomplete.",
		Fix:       "Find out what the program is before you stop it: note the process number from  ss -tulpn  and ask who installed it. If you know it, install it in a folder that only root can write, such as /usr/local/bin or /opt, and restart it with systemctl restart <unit>. If nobody knows it, treat the server as possibly broken into: disconnect it from the network, keep the evidence, and follow your incident plan.",
		Verify:    "For the process number shown by  ss -tulpn  run  readlink /proc/<pid>/exe  as root. The path should be in a folder only root can write and should not end in (deleted).",
		Refs: []check.Ref{
			{Title: "proc_pid_exe(5), Linux man-pages", URL: "https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html"},
			{Title: "proc_pid_fd(5), Linux man-pages", URL: "https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html"},
			{Title: "memfd_create(2), Linux man-pages", URL: "https://man7.org/linux/man-pages/man2/memfd_create.2.html"},
			{Title: "MITRE ATT&CK T1070.004, Indicator Removal: File Deletion", URL: "https://attack.mitre.org/techniques/T1070/004/"},
		},
		Standards: check.Standards{CWE: []string{"CWE-426", "CWE-1327"}, NIST: []string{"CM-7", "CM-8", "SI-7"}, CISTopic: "Known programs behind open ports (CIS Controls v8.1 4.8)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			pub, inc := publicListeners(s)
			if inc != nil {
				return inc
			}
			if len(pub) == 0 {
				return []check.Result{check.PassR("sockets", "No port is reachable from the network")}
			}
			owners, gap := collect.SocketOwners(ctx, s)
			var bad, notes []string
			for _, l := range pub {
				ps := l.Owners(owners)
				if len(ps) == 0 {
					notes = append(notes, "no program holds "+l.String()+" (the kernel itself or another container can)")
				}
				seen := map[string]bool{}
				for _, p := range ps {
					issue := programFileIssue(p)
					if issue == "" && !p.Deleted || seen[p.Name()] {
						continue
					}
					seen[p.Name()] = true
					if issue == "" {
						notes = append(notes, l.String()+": "+p.Name()+" runs a file that was replaced since, see HOST-PKG-008")
						continue
					}
					bad = append(bad, fmt.Sprintf("%s: %s (process %d) %s", l, p.Name(), p.PID, issue))
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("sockets", fmt.Sprintf("%d network-reachable port(s) are answered by a program that is deleted, in memory only or in a temporary folder", len(bad)), bad...)}
			case gap != "":
				return []check.Result{check.IncompleteR("sockets", "Not every process could be read, so the program behind some ports is unknown. Run the scan as root", gap)}
			}
			return []check.Result{check.PassR("sockets", fmt.Sprintf("Looked at %d network-reachable port(s): no program is in memory only, in a temporary folder or deleted outside the package folders", len(pub)), notes...)}
		},
	})
}
