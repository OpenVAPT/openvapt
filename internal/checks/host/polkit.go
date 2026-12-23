package host

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// polkit decides which accounts may ask a system service to do something as
// root. Its rules are read, never run (see polkit_script.go).

const (
	polkitEtc   = "/etc/polkit-1"
	polkitShare = "/usr/share/polkit-1"
	polkitPkla  = polkitEtc + "/localauthority"
	// pklaCompat is the rule file that makes a newer polkit honour .pkla files.
	pklaCompat = "49-polkit-pkla-compat.rules"
	// polkitDefault comes with every polkit that reads .rules files.
	polkitDefault = "50-default.rules"
)

// rootActions are polkit actions that give root, or every file on the disk,
// to whoever may use them. Action names from the policy files of polkit,
// systemd, udisks2, accountsservice, libvirt and PackageKit.
var rootActions = []string{
	"org.freedesktop.policykit.exec",
	"org.freedesktop.systemd1.manage-units", "org.freedesktop.systemd1.manage-unit-files",
	"org.freedesktop.machine1.host-shell",
	"org.freedesktop.udisks2.open-device", "org.freedesktop.udisks2.open-device-system",
	"org.freedesktop.udisks2.modify-device-system", "org.freedesktop.udisks2.filesystem-take-ownership",
	"org.freedesktop.accounts.user-administration",
	"org.libvirt.unix.manage",
	"org.freedesktop.packagekit.package-install-untrusted", "org.freedesktop.packagekit.system-trust-signing-key",
	"org.freedesktop.packagekit.system-sources-configure",
}

// broadGroups hold every ordinary account, or the account of a web server.
var broadGroups = []string{"users", "nogroup", "nobody", "www-data", "apache", "nginx", "http", "domain users"}

// polkitRule is one rule: it says how it answers an action for a caller. The
// answer is empty when the rule leaves the request to the next one. A rule
// without answer stands for a file that is not understood.
type polkitRule struct {
	file   string
	answer func(action string, c polkitCaller) string
}

// pklaEntry is one section of a .pkla file.
type pklaEntry struct {
	file       string
	identities []string
	actions    []string
	results    map[string]string // resultany, resultactive, resultinactive
}

func pklaEntries(f textFile) (out []pklaEntry) {
	for _, l := range activeLines(f.Text) {
		if strings.HasPrefix(l, "[") {
			out = append(out, pklaEntry{file: f.Path, results: map[string]string{}})
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || len(out) == 0 {
			continue
		}
		e := &out[len(out)-1]
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "identity":
			e.identities = strings.Split(v, ";")
		case "action":
			e.actions = strings.Split(v, ";")
		default:
			e.results[k] = strings.ToLower(v)
		}
	}
	return out
}

// pklaMatch reports whether one of the patterns, which know * and ?, fits one
// of the names. In group names, which are given in lower case, upper and lower
// case count as equal, as in Active Directory. prefix is cut from each pattern first.
func pklaMatch(patterns []string, prefix string, names ...string) bool {
	for _, p := range patterns {
		p, ok := strings.CutPrefix(strings.TrimSpace(p), prefix)
		if !ok {
			continue
		}
		p = strings.NewReplacer(`\`, `\\`, "[", `\[`).Replace(p)
		if prefix == "unix-group:" {
			p = strings.ToLower(p)
		}
		for _, n := range names {
			if m, _ := path.Match(p, n); m {
				return true
			}
		}
	}
	return false
}

// pklaRule answers as pkla-check-authorization(8) does: default entries
// first, then groups, then users, and the last entry that matches wins.
func pklaRule(entries []pklaEntry) polkitRule {
	return polkitRule{polkitPkla, func(action string, c polkitCaller) (result string) {
		key := []string{"resultany", "resultinactive", "resultactive"}[c.session()]
		for _, fits := range []func(pklaEntry) bool{
			func(e pklaEntry) bool { return pklaMatch(e.identities, "", "default") },
			func(e pklaEntry) bool { return pklaMatch(e.identities, "unix-group:", c.groups...) },
			func(e pklaEntry) bool { return pklaMatch(e.identities, "unix-user:", "(an ordinary account)") },
		} {
			for _, e := range entries {
				if r := e.results[key]; r != "" && pklaMatch(e.actions, "", action) && fits(e) {
					result = r
				}
			}
		}
		return result
	}}
}

// polkitGrants lists the rules that let an ordinary account use one of
// rootActions with no password. The certain ones are in open. They move to
// unsure when a file that is not understood stands before them, or when sure
// is false, because something unread may decide first. Each action is listed
// once for each file, for the first caller who gets it.
func polkitGrants(ctx context.Context, rules []polkitRule, sure bool) (open, unsure []string) {
	callers := [][]string{nil}
	for _, g := range broadGroups {
		callers = append(callers, []string{g})
	}
	callers = append(callers, broadGroups)
	type grant struct {
		file, who string
		sure      bool
	}
	found := map[grant][]string{}
	listed := map[[2]string]bool{}
	var order []grant
	for _, session := range []struct {
		local, active bool
		text          string
	}{{false, false, ""}, {false, true, " logged in over the network"}, {true, true, " at the console"}, {true, false, " with a console session in the background"}} {
		for i, groups := range callers {
			who := "any account"
			switch {
			case i > 0 && len(groups) == 1:
				who += " in the group " + groups[0]
			case i > 0:
				who += " in several wide groups"
			}
			for _, action := range rootActions {
				if ctx.Err() != nil {
					return open, append(unsure, "the time limit was reached")
				}
				sure := sure
				for _, r := range rules {
					if r.answer == nil {
						sure = false
						continue
					}
					answer := r.answer(action, polkitCaller{groups, session.local, session.active})
					if answer == "" {
						continue
					}
					if k := (grant{r.file, who + session.text, sure}); answer == "yes" && !listed[[2]string{r.file, action}] {
						listed[[2]string{r.file, action}] = true
						if found[k] == nil {
							order = append(order, k)
						}
						found[k] = append(found[k], action)
					}
					break
				}
			}
		}
	}
	for _, k := range order {
		line := fmt.Sprintf("%s: %s, %s", k.file, k.who, shortList(found[k], 3))
		if k.sure {
			open = append(open, line)
		} else {
			unsure = append(unsure, line+", unless a rule that could not be read or understood decides first")
		}
	}
	return open, unsure
}

// polkitFiles reads the rule files in the order polkit uses: by file name,
// and /etc before /usr/share.
func polkitFiles(ctx context.Context, s sys.System) (rules, pkla []textFile, unread []string) {
	rules, unread = readAll(ctx, s, polkitEtc+"/rules.d/*.rules", polkitShare+"/rules.d/*.rules")
	sort.SliceStable(rules, func(i, j int) bool { return path.Base(rules[i].Path) < path.Base(rules[j].Path) })
	pkla, more := readAll(ctx, s, polkitPkla+"/*/*.pkla")
	unread = append(unread, more...)
	for _, d := range []string{polkitEtc + "/rules.d", polkitShare + "/rules.d", polkitPkla} {
		if !folderListed(ctx, s, d) {
			unread = append(unread, d)
		}
	}
	return rules, pkla, unread
}

// folderListed reports whether everything in a folder could be listed. A
// folder that does not exist holds nothing.
func folderListed(ctx context.Context, s sys.System, dir string) bool {
	st, err := statResolved(s, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	w, err := s.Walk(ctx, st.Path, 5000)
	return err == nil && w.Complete
}

// polkitdAccount returns the user and group number of the account that polkit
// reads its rules as, or -1 when it has none.
func polkitdAccount(ctx context.Context, s sys.System) (uid, gid int, passwd fileState) {
	text, st := readState(ctx, s, "/etc/passwd")
	for _, l := range activeLines(text) {
		if f := strings.Split(l, ":"); len(f) > 3 && f[0] == "polkitd" {
			u, err1 := strconv.Atoi(f[2])
			g, err2 := strconv.Atoi(f[3])
			if err1 == nil && err2 == nil {
				return u, g, st
			}
		}
	}
	return -1, -1, st
}

// polkitdReads reports whether the permissions of a rule file and of its
// folders let polkitd read it.
func polkitdReads(ctx context.Context, s sys.System, file string) bool {
	uid, gid, _ := polkitdAccount(ctx, s)
	need := fs.FileMode(0o4)
	for p := file; strings.HasPrefix(p, polkitEtc) || strings.HasPrefix(p, polkitShare); p = path.Dir(p) {
		st, err := statResolved(s, p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false
		}
		mode := st.Mode.Perm()
		switch {
		case err != nil: // gone in the meantime
		case st.UID == uid && mode>>6&need != need, st.UID != uid && st.GID == gid && mode>>3&need != need, st.UID != uid && st.GID != gid && mode&need != need:
			return false
		}
		need = 0o5 // the folders are listed and entered
	}
	return true
}

func polkitInstalled(s sys.System) bool { return exists(s, polkitEtc) || exists(s, polkitShare) }

var (
	refPolkit     = check.Ref{Title: "polkit(8), Debian manual pages (AUTHORIZATION RULES)", URL: "https://manpages.debian.org/stable/polkitd/polkit.8.en.html"}
	refPklaCheck  = check.Ref{Title: "pkla-check-authorization(8), Debian manual pages", URL: "https://manpages.debian.org/bookworm/polkitd-pkla/pkla-check-authorization.8.en.html"}
	refATT1548All = check.Ref{Title: "MITRE ATT&CK T1548, Abuse Elevation Control Mechanism", URL: "https://attack.mitre.org/techniques/T1548/"}
)

func init() {
	check.Register(&check.Check{
		ID: "HOST-SUDO-005", Title: "polkit Rules Give Root Actions to Everyone", Domain: check.DomainHost,
		Severity: check.High, Category: check.CatAccess, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks whether a polkit rule lets any account, or a very wide group, run a root action without a password.",
		Rationale: "polkit is a second way to root besides sudo: pkexec, systemctl, virtual machine and disk tools ask it whether an account may act as root. A rule that answers yes without looking at who asks, often copied from a forum to stop a password prompt, gives root to every account, including the one a hacked website runs as. It does not show up in sudoers.",
		Detection: "Reads the .rules files in /etc/polkit-1/rules.d and /usr/share/polkit-1/rules.d in the order polkit uses, and the .pkla files under /etc/polkit-1/localauthority where polkit still honours them. The rules are JavaScript; they are read, not run. Each rule is worked out for an ordinary account that no rule names and that is only in wide groups (" + strings.Join(broadGroups, ", ") + "), in none, in one and in all of them, with a session at the console, in the background, over the network and with none, for actions that lead to root: pkexec, managing systemd units, a shell on the host, raw disk access, user administration, libvirt management, and unsigned packages or package sources. Fails when the answer is yes. A rule for a named account or a smaller group, such as wheel, sudo or libvirt, does not fail. The check understands the common form of a rule: conditions on the action, the account, its groups and its session, and a result. A file with anything else, such as a loop, a function or a helper program, gives Incomplete and is named, so that you can read it, except for the standard .pkla helper rules and the rule table that SUSE generates, which the check knows. The same goes for a file that polkitd may not be able to read. Who is asked for the administrator password (addAdminRule) is not judged. polkit up to version 0.105 reads .pkla files only; the check recognises it by /etc/polkit-1/localauthority.conf.d and a missing " + polkitDefault + ". Rule files in /run, /usr/local and /var/lib are not read.",
		Fix:       "Open the listed file. Delete the rule, or make it test for a small group of administrators, for example  subject.isInGroup(\"wheel\") , and return polkit.Result.AUTH_ADMIN instead of YES so that a password is asked. Also test action.id for the one action that is needed. In a .pkla file name the administrators' group in Identity= and set ResultAny=, ResultInactive= and ResultActive= to auth_admin. polkit reads changed files by itself. Keep a root session open while you test.",
		Verify:    "From an ordinary account, once for each listed action:  pkcheck --action-id <action> --process $$  answers that authentication is needed or that it is not authorized.",
		Refs:      []check.Ref{refPolkit, refPklaCheck, refATT1548All},
		Standards: check.Standards{CWE: []string{"CWE-250", "CWE-306"}, NIST: []string{"AC-3", "AC-6"}, CISTopic: "Limit who may act as administrator (CIS Controls v8.1 5.4)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			if !polkitInstalled(s) {
				return []check.Result{check.SkipR("polkit", "polkit is not installed")}
			}
			files, pklaFiles, unread := polkitFiles(ctx, s)
			var entries []pklaEntry
			for _, f := range pklaFiles {
				entries = append(entries, pklaEntries(f)...)
			}
			pkla := pklaRule(entries)
			var rules []polkitRule
			var odd, notes []string
			helped := pkla // what the helper program of later versions sees, as polkitd
			for _, f := range pklaFiles {
				if !polkitdReads(ctx, s, f.Path) {
					helped = polkitRule{file: f.Path}
				}
			}
			oldFolder := exists(s, polkitEtc+"/localauthority.conf.d")
			usesPkla, newer, unclear := false, false, false
			for _, f := range files {
				add, ok := polkitFileRules(f, helped)
				switch {
				case !ok:
					odd = append(odd, f.Path+": holds more than the simple rules this check understands")
				case !polkitdReads(ctx, s, f.Path):
					odd = append(odd, f.Path+": may be closed to the polkitd account, which then skips it")
					ok = false
				}
				if !ok {
					add = []polkitRule{{file: f.Path}}
				}
				rules = append(rules, add...)
				helper := slices.ContainsFunc(add, func(r polkitRule) bool { return r.file == helped.file })
				if helper && helped.answer == nil {
					odd = append(odd, helped.file+": may be closed to the polkitd account, which then skips it")
				}
				usesPkla = usesPkla || helper || path.Base(f.Path) == pklaCompat
				if path.Base(f.Path) == polkitDefault {
					// In /etc it may also be a file that an administrator made.
					made := oldFolder && strings.HasPrefix(f.Path, polkitEtc)
					newer, unclear = newer || !made, unclear || made
				}
			}
			sure := len(unread) == 0
			open, unsure := polkitGrants(ctx, rules, sure)
			// Up to version 0.105 polkit reads .pkla files only, although packages
			// may install .rules files too. Later versions bring a default rule,
			// and read .pkla files only through a helper.
			switch open2, unsure2 := polkitGrants(ctx, []polkitRule{pkla}, sure); {
			case usesPkla:
			case newer && len(entries) > 0:
				notes = append(notes, "the .pkla files under "+polkitPkla+" are not used by this polkit, because "+pklaCompat+" is missing")
			case newer:
			case len(files) == 0 || oldFolder && !unclear:
				if open, unsure, odd = open2, unsure2, nil; len(files) > 0 {
					notes = append(notes, "this polkit reads .pkla files only, so its .rules files have no effect")
				}
			case len(open2)+len(unsure2) > 0 || unclear && len(open) > 0:
				open, unsure = nil, append(append(open, unsure...), "it is not clear whether this polkit reads "+polkitPkla)
				unsure = append(append(unsure, open2...), unsure2...)
			}
			if len(open) > 0 {
				return []check.Result{check.FailR("polkit", "polkit lets accounts without special rights run root actions with no password", capLines(open, 25)...)}
			}
			unsure = append(unsure, odd...)
			for _, f := range unread {
				unsure = append(unsure, f+": could not be read in full")
			}
			if len(unsure) > 0 {
				return []check.Result{check.IncompleteR("polkit", "Not every polkit rule could be judged. Run the scan as root and read the listed files by hand", capLines(unsure, 25)...)}
			}
			return []check.Result{check.PassR("polkit", fmt.Sprintf("No rule in %d polkit file(s) gives a root action to every account", len(files)+len(pklaFiles)), notes...)}
		},
	})

	check.Register(&check.Check{
		ID: "HOST-SUDO-006", Title: "polkit Rule Files Writable by Non-Root Users", Domain: check.DomainHost,
		Severity: check.High, Category: check.CatAccess, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks that polkit rule files and their folders belong to root and cannot be changed by group or others.",
		Rationale: "polkit reads its rule files again as soon as one changes. Whoever can write to a rule file, or put a new one into the folder, can allow any action to any account and is root a moment later.",
		Detection: "Looks at the owner and permissions of /etc/polkit-1, /usr/share/polkit-1, their rules.d folders, /etc/polkit-1/localauthority with its folders, and the .rules and .pkla files in them (links are resolved). Fails when one belongs to an account other than root or polkitd, or is writable by group or others. The polkitd account is accepted because polkit itself runs as that account and several distributions give it the folder.",
		Fix:       "chown root:root <file> ; chmod go-w <file>  for each listed path. For a rules.d folder that your distribution gives to polkitd, only remove the write bit of group and others. Then read the rules for lines that you did not add.",
		Verify:    "stat -c '%a %U:%G %n' /etc/polkit-1 /etc/polkit-1/rules.d /etc/polkit-1/rules.d/* /usr/share/polkit-1/rules.d /usr/share/polkit-1/rules.d/*  shows root (or polkitd) and no write bit for group or others.",
		Refs:      []check.Ref{refPolkit, refATT1548All},
		Standards: check.Standards{CWE: []string{"CWE-732"}, NIST: []string{"AC-3", "AC-6", "CM-5"}, CISTopic: "Protect files that decide on administrator rights (CIS Controls v8.1 3.3, 5.4)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			if !polkitInstalled(s) {
				return []check.Result{check.SkipR("polkit", "polkit is not installed")}
			}
			paths := []string{polkitEtc, polkitShare, polkitEtc + "/rules.d", polkitShare + "/rules.d", polkitPkla}
			for _, pat := range []string{polkitEtc + "/rules.d/*.rules", polkitShare + "/rules.d/*.rules", polkitPkla + "/*", polkitPkla + "/*/*.pkla"} {
				m, _ := s.Glob(pat)
				sort.Strings(m)
				paths = append(paths, m...)
			}
			uid, _, passwd := polkitdAccount(ctx, s)
			trusted := map[int]bool{0: true}
			if uid > 0 {
				trusted[uid] = true
			}
			var bad, unread []string
			seen := 0
			for _, p := range paths {
				st, err := statResolved(s, p)
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil {
					unread = append(unread, p)
					continue
				}
				if !isFileOrDir(st) {
					continue
				}
				if isDirInfo(st) && p != polkitEtc && p != polkitShare && !folderListed(ctx, s, p) {
					unread = append(unread, p)
				}
				seen++
				switch {
				case st.Mode.Perm()&0o022 != 0:
					bad = append(bad, fmt.Sprintf("%s %s (writable by group or others)", perm(st.Mode), p))
				case !trusted[st.UID] && passwd == fileRead:
					bad = append(bad, fmt.Sprintf("%s uid=%d %s (not owned by root)", perm(st.Mode), st.UID, p))
				case !trusted[st.UID]:
					unread = append(unread, fmt.Sprintf("the name of uid %d, the owner of %s", st.UID, p))
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("polkit", "polkit rules can be changed by users other than root", capLines(bad, 25)...)}
			case len(unread) > 0:
				return []check.Result{check.IncompleteR("polkit", "Some polkit folders could not be looked into. Run the scan as root", unread...)}
			}
			return []check.Result{check.PassR("polkit", fmt.Sprintf("%d polkit folder(s) and rule file(s) belong to root and are not writable by others", seen))}
		},
	})
}
