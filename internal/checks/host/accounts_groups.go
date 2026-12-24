package host

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Group membership and account records that quietly give or hide privilege.
// Only /etc/passwd, /etc/group, /etc/shadow and the PAM login stacks are
// read, which other checks in this package read as well.

var (
	refPasswdMan = check.Ref{Title: "passwd(5), Linux man-pages", URL: "https://man7.org/linux/man-pages/man5/passwd.5.html"}
	refShadowMan = check.Ref{Title: "shadow(5), Linux man-pages", URL: "https://man7.org/linux/man-pages/man5/shadow.5.html"}
)

// rootEquivalentGroups are groups whose members can become root without sudo
// and without a password. The docker group has its own check, HOST-CTR-008.
var rootEquivalentGroups = []struct{ name, why string }{
	{"disk", "reads and writes the raw disks, so every file on them"},
	{"kmem", "reads kernel memory"},
	{"shadow", "reads the password hashes"},
	{"lxd", "can start a container with the host's disk mounted"},
	{"incus-admin", "can start a container with the host's disk mounted"},
	{"libvirt", "can start a virtual machine with a host disk attached"},
}

// groupSources matches the group line of /etc/nsswitch.conf.
var groupSources = regexp.MustCompile(`(?m)^\s*group:([^#\n]*)`)

// localGroupsOnly reports whether every group is in /etc/group or made by
// systemd for its own services, so a missing one is really missing.
func localGroupsOnly(ctx context.Context, s sys.System) bool {
	text, _, _ := readText(ctx, s, "/etc/nsswitch.conf")
	m := groupSources.FindStringSubmatch(text)
	if m == nil {
		return true
	}
	for _, src := range strings.Fields(m[1]) {
		switch {
		case strings.HasPrefix(src, "["), src == "files", src == "compat", src == "db", src == "systemd":
		default:
			return false
		}
	}
	return true
}

// gidZeroExempt are accounts some distributions ship with group 0. They have
// no login shell and no password.
var gidZeroExempt = nameSet("root sync shutdown halt operator")

func init() {
	check.Register(&check.Check{
		ID: "HOST-USR-011", Title: "Accounts in Root-Equivalent Groups", Domain: check.DomainHost,
		Severity: check.High, Category: check.CatIdentity, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Lists accounts in groups whose members can become root without sudo: disk, kmem, shadow, lxd, incus-admin and libvirt.",
		Rationale: "Some groups are as strong as root but do not look like it. A member of disk can read and change any file through the disk device, a member of lxd or libvirt can attach the host's disk to a container or virtual machine, and a member of shadow can take the password hashes away to guess them. None of this asks for a password or leaves a sudo log.",
		Detection: "Reads /etc/group and /etc/passwd and lists every member of the groups disk, kmem, shadow, lxd, incus-admin and libvirt, including accounts that have one of them as their primary group. root is not counted, and neither is an account whose own sudo rule already gives it everything without a password, as on many cloud images, because the group adds nothing to that; when the sudo rules cannot be read in full, such members are reported as Incomplete. The docker group is covered by HOST-CTR-008, and sudo and wheel are left out because they ask for a password and are logged.",
		Fix:       "Remove each account that does not need it:  gpasswd -d <user> <group> . The change takes effect at the next login. Give the few people who manage disks, containers or virtual machines a named sudo rule instead.",
		Verify:    "getent group disk kmem shadow lxd incus-admin libvirt  shows no names after the last colon, other than root.",
		Refs: []check.Ref{{Title: "Debian Wiki, SystemGroups", URL: "https://wiki.debian.org/SystemGroups"},
			{Title: "LXD documentation, Security (access to the LXD daemon)", URL: "https://documentation.ubuntu.com/lxd/latest/explanation/security/"}, refNIST80053},
		Standards: check.Standards{CWE: []string{"CWE-250", "CWE-266"}, NIST: []string{"AC-2", "AC-6"}, CISTopic: "Restrict administrator privileges (CIS Controls v8.1 5.4)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			already := map[string]bool{}
			sudo := readSudoers(ctx, s)
			for _, r := range sudo.sudoRules() {
				if r.Command == "ALL" && r.AsRoot && r.NoPasswd {
					already[r.Who] = !r.Negated
				}
			}
			var bad []string
			if _, st := readState(ctx, s, "/etc/group"); st == fileMissing {
				return []check.Result{check.SkipR("/etc/group", "The file does not exist")}
			}
			complete := true
			for _, g := range rootEquivalentGroups {
				members, all := groupMembers(ctx, s, g.name)
				complete = complete && all
				members = slices.DeleteFunc(members, func(m string) bool { return already[m] })
				if len(members) > 0 {
					bad = append(bad, fmt.Sprintf("%s: %s (%s)", g.name, strings.Join(members, ", "), g.why))
				}
			}
			if len(bad) > 0 && len(sudo.Unreadable) > 0 { // a rule there may give them everything already
				return []check.Result{check.IncompleteR("/etc/group", "Accounts are in groups that lead to root, but the sudo rules could not be read in full, so it is not known whether these accounts have full rights already", append(bad, sudo.Unreadable...)...)}
			}
			if len(bad) > 0 {
				return []check.Result{check.FailR("/etc/group", "Accounts can become root through a group", bad...)}
			}
			if !complete {
				return []check.Result{check.IncompleteR("/etc/group", "The groups or accounts could not be read in full")}
			}
			return []check.Result{check.PassR("/etc/group", "No account gains root through one of these groups")}
		},
	})

	check.Register(&check.Check{
		ID: "HOST-USR-012", Title: "Account Records That Hide or Confuse Access", Domain: check.DomainHost,
		Severity: check.Low, Category: check.CatIdentity, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",
		Summary:   "Checks for ordinary accounts whose main group is root's, accounts whose main group does not exist, and password change dates in the future.",
		Rationale: "An account with group 0 as its main group can read and change everything that is open to root's group. A main group that does not exist is given to whoever creates the next group with that number. A password change date in the future stops password ageing for that account, so an expired or stolen password keeps working, and it is a common sign of an edited shadow file or a wrong clock.",
		Detection: "Reads /etc/passwd and /etc/group for accounts other than root, sync, shutdown, halt and operator with group id 0, and for main groups missing from /etc/group (not judged when /etc/nsswitch.conf also takes groups from a directory service). As root, reads /etc/shadow for a last password change later than tomorrow. Hashes are never copied into the report.",
		Fix:       "Give the account its own group (usermod -g <group> <user>), create the missing group or remove the unused account, and set a real change date (chage -d <YYYY-MM-DD> <user>) after finding out why the date was wrong.",
		Verify:    "awk -F: '$4==0' /etc/passwd  lists only root and the system accounts named above;  chage -l <user>  shows a past date.",
		Refs:      []check.Ref{refPasswdMan, refShadowMan},
		Standards: check.Standards{CWE: []string{"CWE-266", "CWE-262"}, NIST: []string{"AC-2", "IA-5"}, CISTopic: "User accounts: group 0, existing groups and password change dates"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			pt, complete, ok := readText(ctx, s, "/etc/passwd")
			if !ok || !complete {
				return []check.Result{check.IncompleteR("/etc/passwd", "Could not be read fully")}
			}
			gt, complete, gok := readText(ctx, s, "/etc/group")
			gok = gok && complete && localGroupsOnly(ctx, s)
			gids := map[string]bool{}
			for _, line := range strings.Split(gt, "\n") {
				if f := strings.Split(line, ":"); len(f) >= 3 {
					gids[f[2]] = true
				}
			}
			var bad []string
			for _, line := range strings.Split(pt, "\n") {
				f := strings.Split(line, ":")
				if len(f) < 7 || f[0] == "" || strings.HasPrefix(f[0], "+") || strings.HasPrefix(f[0], "-") {
					continue
				}
				if f[3] == "0" && f[2] != "0" && !gidZeroExempt[f[0]] {
					bad = append(bad, f[0]+": main group is root's group (gid 0)")
				}
				if gok && !gids[f[3]] {
					bad = append(bad, f[0]+": main group "+f[3]+" does not exist")
				}
			}
			st, complete, shadowOK := readText(ctx, s, "/etc/shadow")
			shadowOK = shadowOK && complete
			tomorrow := int(time.Now().Unix()/86400) + 1
			for _, line := range strings.Split(st, "\n") {
				f := strings.Split(line, ":")
				if len(f) < 3 {
					continue
				}
				if day, ok := atoi(f[2]); ok && day > tomorrow {
					bad = append(bad, f[0]+": the last password change is in the future ("+time.Unix(int64(day)*86400, 0).UTC().Format("2006-01-02")+")")
				}
			}
			if len(bad) > 0 {
				return []check.Result{check.FailR("/etc/passwd", "Account records need correcting", bad...)}
			}
			if !shadowOK {
				return []check.Result{check.IncompleteR("/etc/shadow", "Password change dates could not be read (run as root); the group records are in order")}
			}
			if !gok {
				return []check.Result{check.PassR("/etc/passwd", "No ordinary account has group 0, and password change dates are in order. Whether every main group exists was not judged, because groups also come from a directory service or /etc/group could not be read")}
			}
			return []check.Result{check.PassR("/etc/passwd", "Main groups and password change dates are in order")}
		},
	})

	check.Register(&check.Check{
		ID: "HOST-PAM-010", Title: "Login Accepts Accounts With an Empty Password", Domain: check.DomainHost,
		Severity: check.Low, Category: check.CatIdentity, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",
		Summary:   "Checks whether the PAM login stack lets an account with an empty password log in (the nullok option).",
		Rationale: "With nullok, an account whose password field is empty needs no password at all. Several distributions ship it. HOST-USR-002 finds such accounts today; removing nullok makes sure that one created tomorrow, by a mistake or by an intruder, cannot be used.",
		Detection: "Reads /etc/pam.d/common-auth, system-auth, password-auth and base-auth (the login file of Alpine Linux) and reports an active auth line of pam_unix.so that has the nullok option, or nullok_secure, the form of older Debian releases that accepts an empty password on the terminals in /etc/securetty.",
		Fix:       "Debian and Ubuntu: remove nullok (or nullok_secure) from /etc/pam.d/common-auth (run pam-auth-update afterwards if it manages the file). RHEL family:  authselect enable-feature without-nullok . Alpine: remove nullok from /etc/pam.d/base-auth. First confirm with HOST-USR-002 that no account depends on it, and keep a root session open while you test.",
		Verify:    "grep -E '^auth.*nullok' /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/base-auth  prints nothing.",
		Refs:      []check.Ref{{Title: "pam_unix(8), Linux man-pages", URL: "https://man7.org/linux/man-pages/man8/pam_unix.8.html"}},
		Standards: check.Standards{CWE: []string{"CWE-258", "CWE-521"}, NIST: []string{"IA-5"}, CISTopic: "PAM: pam_unix does not include nullok"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			files, unreadable := pamStacks(ctx, s, append(slices.Clone(authStacks), "/etc/pam.d/base-auth"))
			var bad []string
			for _, f := range files {
				for _, l := range activeLines(f.Text) {
					w := strings.Fields(l)
					if strings.TrimPrefix(w[0], "-") == "auth" && strings.Contains(l, "pam_unix.so") && (slices.Contains(w, "nullok") || slices.Contains(w, "nullok_secure")) {
						bad = append(bad, f.Path+": "+strings.Join(w, " "))
					}
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("PAM", "The login stack accepts empty passwords", bad...)}
			case len(unreadable) > 0:
				return []check.Result{check.IncompleteR("PAM", "Some PAM files could not be read", unreadable...)}
			case len(files) == 0:
				return []check.Result{check.SkipR("PAM", "None of the PAM login files that this check reads was found")}
			}
			return []check.Result{check.PassR("PAM", "The login stack does not accept empty passwords")}
		},
	})
}
