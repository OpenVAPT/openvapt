package host

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// capNames are the Linux capabilities by number (linux/capability.h).
var capNames = strings.Fields(`chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap
linux_immutable net_bind_service net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio
sys_chroot sys_ptrace sys_pacct sys_admin sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease
audit_write audit_control setfcap mac_override mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf
checkpoint_restore`)

// rootCaps are the capabilities that alone lead to full root, to every file
// or to the running kernel (capabilities(7)).
var rootCaps = strings.Fields(`setuid setgid dac_override dac_read_search sys_admin sys_ptrace sys_module
chown fowner setfcap bpf sys_rawio mknod`)

// shippedCaps lists programs that distributions ship with one of rootCaps, by
// path below /usr. Read 2026-12-23 from the Fedora package sources (httpd,
// shadow-utils, sssd, snapd and older systemd spec files) and the openSUSE permissions
// package (cdrecord). Programs that ship with other capabilities only, such as
// ping, arping, clockdiff, fping, mtr-packet, dumpcap and gst-ptp-helper, need
// no entry.
var shippedCaps = map[string]string{
	"bin/newuidmap": "setuid", "bin/newgidmap": "setgid", "bin/cdrecord": "sys_rawio",
	"bin/systemd-detect-virt": "dac_override sys_ptrace",
	"bin/suexec":              "setuid setgid", "sbin/suexec": "setuid setgid",
	"libexec/sssd/sssd_pam": "dac_read_search", "libexec/sssd/ldap_child": "dac_read_search",
	"libexec/sssd/krb5_child": "dac_read_search setuid setgid", "libexec/sssd/selinux_child": "setuid setgid",
	"lib/snapd/snap-confine":     snapConfineCaps,
	"libexec/snapd/snap-confine": snapConfineCaps,
}

const snapConfineCaps = "chown dac_override dac_read_search fowner setgid setuid sys_ptrace sys_admin"

// fileCaps is a decoded security.capability attribute.
type fileCaps struct {
	Permitted []string // names without the cap_ prefix
	// Namespaced is true when the capabilities count only inside a user
	// namespace, such as a rootless container, and the host ignores them.
	Namespaced bool
}

// parseFileCaps decodes the three layouts of vfs_cap_data in
// linux/capability.h: a little-endian word with the revision in the top byte,
// then one (revision 1) or two (2 and 3) pairs of permitted and inheritable
// words, then for revision 3 the user id of the namespace's root.
func parseFileCaps(b []byte) (c fileCaps, ok bool) {
	word := func(i int) uint32 { return binary.LittleEndian.Uint32(b[4*i:]) }
	if len(b) < 4 {
		return c, false
	}
	var bits uint64
	switch rev := word(0) >> 24; {
	case rev == 1 && len(b) == 12:
		bits = uint64(word(1))
	case rev == 2 && len(b) == 20, rev == 3 && len(b) == 24:
		bits = uint64(word(1)) | uint64(word(3))<<32
		c.Namespaced = rev == 3 && word(5) != 0
	default:
		return c, false
	}
	for i := range 64 {
		if bits&(1<<i) == 0 {
			continue
		}
		name := fmt.Sprint(i) // newer than this list
		if i < len(capNames) {
			name = capNames[i]
		}
		c.Permitted = append(c.Permitted, name)
	}
	return c, true
}

// rootPowers returns the capabilities in c that lead to root and that p is
// not known to be shipped with.
func rootPowers(p string, c fileCaps) []string {
	known := strings.Fields(shippedCaps[strings.TrimPrefix(strings.TrimPrefix(p, "/usr"), "/")])
	var out []string
	for _, n := range c.Permitted {
		if slices.Contains(rootCaps, n) && !slices.Contains(known, n) {
			out = append(out, "cap_"+n)
		}
	}
	return out
}

func init() {
	check.Register(&check.Check{
		ID: "HOST-FS-026", Title: "Programs With Dangerous File Capabilities", Domain: check.DomainHost,
		Severity: check.High, Category: check.CatAccess, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Looks for programs that carry a part of root's powers as a file capability strong enough to become root.",
		Rationale: "A file capability gives everybody who starts a program one part of root's powers. That is better than the SUID bit when the part is small, such as opening raw sockets for ping. Some parts are as good as all of root: a program with cap_setuid can become root, and one with cap_dac_override can change any file. On an interpreter such as python or perl, any script gets that power. Such a program looks like any other in a listing, because ls does not show capabilities.",
		Detection: "Reads the capability attribute (security.capability) of the executable files found in /bin, /sbin, /usr/bin, /usr/sbin, /usr/libexec and /usr/lib, with the same limits and skipped folders as HOST-FS-016; the files are not opened. Fails when a program may use cap_setuid, cap_setgid, cap_dac_override, cap_dac_read_search, cap_sys_admin, cap_sys_ptrace, cap_sys_module, cap_chown, cap_fowner, cap_setfcap, cap_bpf, cap_sys_rawio or cap_mknod. Left out are programs that distributions ship that way, each with only its own capabilities and in its own folder: newuidmap, newgidmap, suexec, snap-confine, systemd-detect-virt, cdrecord and four helpers of sssd. A program that only its owner or group may start is listed with that owner and group. Other capabilities, such as cap_net_raw on ping, are listed and do not fail. Capabilities that count only inside a user namespace are noted, because the kernel ignores them on the host. Programs outside these folders, for example in /usr/local or /opt, are not looked at.",
		Fix:       "For each listed program find out who set the capability and why. Remove it with  setcap -r <path> . If a service needs the power, give it to that one service instead: AmbientCapabilities= and CapabilityBoundingSet= in its systemd unit. Never set a capability on an interpreter or a shell. If nobody can explain an entry, treat the server as possibly broken into. Caution: a package can set the capability again when it is updated.",
		Verify:    "getcap -r /usr/bin /usr/sbin /usr/libexec /usr/lib 2>/dev/null  shows no program with the listed capabilities.",
		Refs: []check.Ref{
			{Title: "capabilities(7), Linux man-pages", URL: "https://man7.org/linux/man-pages/man7/capabilities.7.html"},
			{Title: "getcap(8), Linux man-pages", URL: "https://man7.org/linux/man-pages/man8/getcap.8.html"},
			refATT1548,
		},
		Standards: check.Standards{CWE: []string{"CWE-250", "CWE-732"}, NIST: []string{"AC-6", "CM-7"}, CISTopic: "Audit programs that run with raised rights (CIS Controls v8.1 4.1, 5.4)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			programs, complete := walkPrograms(ctx, s)
			var bad, notes []string
			seen, unread := 0, 0
			for _, f := range programs {
				if ctx.Err() != nil {
					complete = false
					break
				}
				if f.Mode.Perm()&0o111 == 0 {
					continue
				}
				raw, err := s.FileCaps(f.Path)
				if errors.Is(err, fs.ErrNotExist) {
					continue // removed since the walk
				}
				if err != nil {
					unread++
					continue
				}
				seen++
				if len(raw) == 0 {
					continue
				}
				c, ok := parseFileCaps(raw)
				if !ok {
					unread++
					continue
				}
				powers := rootPowers(f.Path, c)
				switch {
				case c.Namespaced:
					notes = append(notes, f.Path+": counts only inside a user namespace")
				case len(powers) > 0:
					line := f.Path + ": " + strings.Join(powers, ", ")
					if isInterpreter(path.Base(f.Path)) {
						line += " on an interpreter, so any script gets it"
					}
					if m := f.Mode.Perm(); m&0o001 == 0 {
						line += fmt.Sprintf(" (mode %s, uid %d, gid %d: not everybody may start it)", perm(m), f.UID, f.GID)
					}
					bad = append(bad, line)
				case len(c.Permitted) > 0:
					notes = append(notes, f.Path+": cap_"+strings.Join(c.Permitted, ", cap_"))
				}
			}
			sort.Strings(bad)
			sort.Strings(notes)
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("filesystem", fmt.Sprintf("%d program(s) have a capability that can lead to root", len(bad)), capLines(bad, 25)...)}
			case !complete || unread > 0 || seen == 0:
				return []check.Result{check.IncompleteR("filesystem", fmt.Sprintf("The capabilities of %d program(s) were read, but not every program could be looked at", seen), capLines(notes, 25)...)}
			}
			return []check.Result{check.PassR("filesystem", fmt.Sprintf("None of %d programs has an unexpected capability that can lead to root", seen), capLines(notes, 25)...)}
		},
	})
}
