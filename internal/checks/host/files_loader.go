package host

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Shared temporary filesystems and the dynamic loader's configuration.

var (
	refTmpfs    = check.Ref{Title: "Linux kernel documentation, Tmpfs", URL: "https://docs.kernel.org/filesystems/tmpfs.html"}
	refLdSo     = check.Ref{Title: "ld.so(8), Linux man-pages (/etc/ld.so.preload)", URL: "https://man7.org/linux/man-pages/man8/ld.so.8.html"}
	refATT1574  = check.Ref{Title: "MITRE ATT&CK T1574.006, Hijack Execution Flow: Dynamic Linker Hijacking", URL: "https://attack.mitre.org/techniques/T1574/006/"}
	loaderDirs  = []string{"/lib", "/usr/lib", "/lib64", "/usr/lib64", "/usr/local/lib"}
	loaderFiles = []string{"/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/ld.so.preload"}
)

func init() {
	check.Register(&check.Check{
		ID:        "HOST-FS-023",
		Title:     "/tmp or /dev/shm Not a Separate Filesystem",
		Domain:    check.DomainHost,
		Severity:  check.Low,
		Category:  check.CatConfig,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:L",
		Summary:   "Checks that /tmp and /dev/shm are each their own mount, so they can carry restricting mount options and cannot fill the root filesystem.",
		Rationale: "Every account can write to /tmp and /dev/shm. When they are plain folders on the root filesystem, any user or compromised service can fill the disk and stop the server, and the nodev, nosuid and noexec options that HOST-FS-008 and HOST-FS-013 look for cannot be applied at all.",
		Detection: "Reads /proc/mounts (no command is run) and looks for a mount entry for /tmp and for /dev/shm. Either one missing fails. Unreadable or partial /proc/mounts is reported as incomplete.",
		Fix:       "Mount /tmp as tmpfs or its own volume, for example  systemctl enable --now tmp.mount  or a line in /etc/fstab such as  tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,size=2G 0 0 , and make sure /dev/shm is mounted (tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0). Caution: tmpfs lives in memory and is emptied at reboot, so size it for what your software writes there, and keep console access when editing /etc/fstab.",
		Verify:    "findmnt /tmp ; findmnt /dev/shm  each print a mount line.",
		Refs:      []check.Ref{refTmpfs, refNIST800123, refCISBenchmarks},
		Standards: check.Standards{CWE: []string{"CWE-770"}, NIST: []string{"CM-6", "SC-5"}, CISTopic: "Separate filesystems for /tmp and /dev/shm (CIS Controls v8.1 4.1)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			m, ok := mounts(ctx, s)
			if !ok {
				return []check.Result{check.IncompleteR("/proc/mounts", "Mount table could not be read")}
			}
			var missing, ev []string
			for _, p := range []string{"/tmp", "/dev/shm"} {
				if opts, found := m[p]; found {
					ev = append(ev, p+" is a mount ("+opts+")")
				} else {
					missing = append(missing, p)
				}
			}
			if len(missing) > 0 {
				return []check.Result{check.FailR("/proc/mounts", strings.Join(missing, " and ")+" is not a separate mount", ev...)}
			}
			return []check.Result{check.PassR("/proc/mounts", "/tmp and /dev/shm are separate mounts", ev...)}
		},
	})

	check.Register(&check.Check{
		ID:        "HOST-FS-024",
		Title:     "Dynamic Loader Preload or Library Path Open to Tampering",
		Domain:    check.DomainHost,
		Severity:  check.High,
		Category:  check.CatAccess,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks for libraries forced into every program through /etc/ld.so.preload, and for loader configuration files or library folders that users other than root can change.",
		Rationale: "The dynamic loader reads /etc/ld.so.preload and loads the libraries it lists into every program on the machine, including those run by root. That is a favourite way to hide a rootkit, and very few servers need it. In the same way, whoever can write to a loader configuration file or to a folder on the library search path can place a library that privileged programs then load.",
		Detection: "Reads /etc/ld.so.preload and fails when it names any library. Stats /etc/ld.so.conf, /etc/ld.so.conf.d and its *.conf files, and /etc/ld.so.preload, and fails when one is not owned by root or is writable by group or others. Follows the include lines of those files (patterns under /etc only) and treats the files they match the same way. Reads the folders listed in those configuration files, adds the standard ones (/lib, /usr/lib, /lib64, /usr/lib64, /usr/local/lib), resolves symbolic links and fails when a folder is not owned by root or is writable by group or others. One layout is accepted with a note: on Debian, when /etc/staff-group-for-usr-local exists, a folder under /usr/local owned by root and group staff and not writable by others (mode 2775), which Debian Policy 9.1.2 provides for. Library files themselves are not read.",
		Fix:       "Find out what put each entry in /etc/ld.so.preload (dpkg -S or rpm -qf on the library); remove entries you cannot account for and investigate the machine as possibly compromised. A few tools add an entry on purpose (some monitoring agents and memory allocators): record those as accepted. For the listed files and folders:  chown root:root <path> && chmod go-w <path> , then run  ldconfig .",
		Verify:    "cat /etc/ld.so.preload  prints nothing or the file is absent;  stat -c '%a %U %n' /etc/ld.so.conf /etc/ld.so.conf.d /etc/ld.so.conf.d/*  shows root and no group or other write bit.",
		Refs:      []check.Ref{refLdSo, refATT1574},
		Standards: check.Standards{CWE: []string{"CWE-427", "CWE-732"}, NIST: []string{"SI-7", "CM-5", "AC-6"}, CISTopic: "Protect the dynamic loader configuration (CIS Controls v8.1 3.3)"},
		Run: check.Careful(func(ctx context.Context, s sys.System) []check.Result {
			var bad []string
			incomplete := false
			seen := 0
			switch text, st := readState(ctx, s, "/etc/ld.so.preload"); st {
			case fileUnreadable:
				incomplete = true
			case fileRead:
				for _, l := range activeLines(text) {
					for _, lib := range strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' || r == ':' }) {
						bad = append(bad, "/etc/ld.so.preload loads "+lib+" into every program")
					}
				}
			}
			files := append([]string{}, loaderFiles...)
			confs, _ := s.Glob("/etc/ld.so.conf.d/*.conf")
			sort.Strings(confs)
			files = append(files, confs...)
			dirs := append([]string{}, loaderDirs...)
			queued := map[string]bool{}
			for _, p := range files {
				queued[p] = true
			}
			// files grows while it is read: an include line adds the files
			// its pattern matches (under /etc only, at most 100 in all).
			for i := 0; i < len(files); i++ {
				p := files[i]
				st, ok := statEffective(s, p)
				if !ok || !isFileOrDir(st) {
					continue
				}
				seen++
				if msg := loaderWritable(st); msg != "" {
					bad = append(bad, fmt.Sprintf("%s uid=%d %s (%s)", perm(st.Mode), st.UID, p, msg))
				}
				if isDirInfo(st) || p == "/etc/ld.so.preload" {
					continue
				}
				text, rs := readState(ctx, s, p)
				if rs == fileUnreadable {
					incomplete = true
				}
				for _, l := range activeLines(text) {
					f := strings.Fields(l)
					if strings.HasPrefix(l, "/") {
						dirs = append(dirs, f[0])
					}
					if len(f) < 2 || f[0] != "include" {
						continue
					}
					pat := f[1]
					if !strings.HasPrefix(pat, "/") {
						pat = path.Join(path.Dir(p), pat)
					}
					if pat = path.Clean(pat); !strings.HasPrefix(pat, "/etc/") {
						incomplete = true // named, but outside what a scan reads
						continue
					}
					more, _ := s.Glob(pat)
					sort.Strings(more)
					for _, m := range more {
						if queued[m] {
							continue
						}
						if len(files) >= 100 {
							incomplete = true
							break
						}
						queued[m] = true
						files = append(files, m)
					}
				}
			}
			var notes []string
			checked := map[string]bool{}
			for _, d := range dirs {
				st, ok := statEffective(s, d)
				if !ok || !isDirInfo(st) || checked[st.Path+"|"+d] {
					continue
				}
				checked[st.Path+"|"+d] = true
				seen++
				if msg := loaderWritable(st); msg != "" {
					if debianStaffFolder(ctx, s, st) {
						notes = append(notes, fmt.Sprintf("%s %s is writable by group staff, as Debian Policy 9.1.2 provides when /etc/staff-group-for-usr-local exists; keep that group empty or limited to administrators", perm(st.Mode), d))
						continue
					}
					bad = append(bad, fmt.Sprintf("%s uid=%d %s (library folder, %s)", perm(st.Mode), st.UID, d, msg))
				}
			}
			sort.Strings(bad)
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("ld.so", "The dynamic loader preloads a library or its configuration can be changed by non-root users", bad...)}
			case incomplete:
				return []check.Result{check.IncompleteR("ld.so", "A loader configuration file exists but could not be read")}
			case seen == 0:
				return []check.Result{check.SkipR("ld.so", "No dynamic loader configuration or library folder was found")}
			}
			return []check.Result{check.PassR("ld.so", fmt.Sprintf("No preloaded library; %d loader file(s) and folder(s) are owned by root and not writable by others", seen), notes...)}
		}),
	})
}

// debianStaffFolder reports the one group-writable layout a distribution
// sanctions: a folder under /usr/local owned by root, group staff, not
// writable by others, on a Debian system that keeps the marker file
// /etc/staff-group-for-usr-local (Debian Policy 9.1.2).
func debianStaffFolder(ctx context.Context, s sys.System, st sys.FileInfo) bool {
	if st.UID != 0 || st.Mode.Perm()&0o002 != 0 || (st.Path != "/usr/local" && !strings.HasPrefix(st.Path, "/usr/local/")) {
		return false
	}
	if _, err := s.Stat("/etc/staff-group-for-usr-local"); err != nil {
		return false
	}
	text, _, ok := readText(ctx, s, "/etc/group")
	if !ok {
		return false
	}
	for _, l := range strings.Split(text, "\n") {
		if f := strings.Split(l, ":"); len(f) >= 3 && f[0] == "staff" {
			return f[2] == strconv.Itoa(st.GID)
		}
	}
	return false
}

// loaderWritable says why a loader file or library folder is open to
// tampering, or "".
func loaderWritable(st sys.FileInfo) string {
	switch {
	case st.UID != 0:
		return "not owned by root"
	case st.Mode.Perm()&0o022 != 0:
		return "writable by group or others"
	}
	return ""
}
