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

// polkitRule is one rule: it says how it answers an action for an ordinary
// account, on the console (console) or logged in from elsewhere.
type polkitRule struct {
	file   string
	answer func(action string, console bool) jsOutcome
}

// grantAnswer sorts what a rule can return for one request.
type grantAnswer struct{ yes, maybeYes, next bool }

func judgeOutcome(o jsOutcome) (g grantAnswer) {
	other := 0
	g.next = o.next
	for _, v := range o.vals {
		switch v := v.(type) {
		case jsUnknown:
			g.maybeYes, g.next = true, true
		case string:
			if v == "yes" {
				g.yes = true
			} else {
				other++
			}
		default: // null and undefined hand the request to the next rule
			g.next = true
		}
	}
	if g.yes && (g.next || other > 0) {
		g.yes, g.maybeYes = false, true
	}
	return g
}

// jsRules collects the rules that the rule files add, in their order.
func jsRules(files []textFile, pkla polkitRule) (rules []polkitRule, unread []string) {
	run := &jsRun{}
	var file string
	result := &jsObject{props: map[string]any{
		"YES": "yes", "NO": "no", "AUTH_SELF": "auth_self", "AUTH_SELF_KEEP": "auth_self_keep",
		"AUTH_ADMIN": "auth_admin", "AUTH_ADMIN_KEEP": "auth_admin_keep", "NOT_HANDLED": nil,
	}}
	ignore := func([]any) any { return nil }
	var added []*jsFunc
	unknownRule := false
	polkit := &jsObject{props: map[string]any{"Result": result}, methods: map[string]func([]any) any{
		"addAdminRule": ignore, "log": ignore,
		"addRule": func(args []any) any {
			if len(args) == 1 {
				if f, ok := args[0].(*jsFunc); ok && run.maybe == 0 {
					added = append(added, f)
					return nil
				}
			}
			unknownRule = true
			return nil
		},
	}}
	global := &jsScope{vars: map[string]any{"polkit": polkit}, run: run}
	for _, f := range files {
		if file = f.Path; path.Base(file) == pklaCompat && strings.Contains(f.Text, "pkla-check-authorization") {
			if pkla.answer != nil {
				rules = append(rules, pkla)
			}
			continue
		}
		added, unknownRule = nil, false
		if !jsLoad(f.Text, global) || unknownRule {
			unread = append(unread, file)
		}
		for _, fn := range added {
			rules = append(rules, polkitRule{file, func(action string, console bool) jsOutcome {
				run.depth, run.maybe = 0, 0
				return fn.outcome([]any{jsAction(action), jsSubject(console)})
			}})
		}
	}
	return rules, unread
}

func jsAction(id string) *jsObject {
	return &jsObject{props: map[string]any{"id": id}}
}

// jsSubject is an account that is in no special group and that no rule names.
func jsSubject(console bool) *jsObject {
	groups := make([]any, len(broadGroups))
	for i, g := range broadGroups {
		groups[i] = g
	}
	return &jsObject{
		props: map[string]any{"user": "(an ordinary account)", "groups": &jsList{items: groups}, "local": console, "active": console},
		methods: map[string]func([]any) any{
			"isInGroup": func(args []any) any {
				if g, ok := jsText(args); ok {
					return slices.Contains(broadGroups, strings.ToLower(g))
				}
				return jsUnknown{}
			},
			"isInNetGroup": func([]any) any { return false },
		},
	}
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
// of the names. prefix is cut from each pattern first.
func pklaMatch(patterns []string, prefix string, names ...string) bool {
	for _, p := range patterns {
		p, ok := strings.CutPrefix(strings.TrimSpace(p), prefix)
		if !ok {
			continue
		}
		p = strings.NewReplacer(`\`, `\\`, "[", `\[`).Replace(p)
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
	return polkitRule{polkitPkla, func(action string, console bool) jsOutcome {
		result := ""
		for _, fits := range []func(pklaEntry) bool{
			func(e pklaEntry) bool { return pklaMatch(e.identities, "", "default") },
			func(e pklaEntry) bool { return pklaMatch(e.identities, "unix-group:", broadGroups...) },
			func(e pklaEntry) bool { return pklaMatch(e.identities, "unix-user:", "(an ordinary account)") },
		} {
			for _, e := range entries {
				key := "resultany"
				if console {
					key = "resultactive"
				}
				if r := e.results[key]; r != "" && fits(e) && pklaMatch(e.actions, "", action) {
					result = r
				}
			}
		}
		if result == "" {
			return jsOutcome{next: true}
		}
		return jsOutcome{vals: []any{result}}
	}}
}

// polkitGrants works out which rules let an ordinary account use one of
// rootActions with no password. open holds the certain ones, unsure those
// that depend on something the reader cannot know.
func polkitGrants(rules []polkitRule) (open, unsure []string) {
	type grant struct {
		file          string
		console, sure bool
	}
	found := map[grant][]string{}
	var order []grant
	for _, console := range []bool{false, true} {
		for _, action := range rootActions {
			for _, r := range rules {
				g := judgeOutcome(r.answer(action, console))
				if g.yes || g.maybeYes {
					k := grant{r.file, console, g.yes}
					if console && slices.Contains(found[grant{r.file, false, g.yes}], action) {
						break // already reported for every login
					}
					if found[k] == nil {
						order = append(order, k)
					}
					if !slices.Contains(found[k], action) {
						found[k] = append(found[k], action)
					}
				}
				if !g.next {
					break
				}
			}
		}
	}
	for _, k := range order {
		who := "any account"
		if k.console {
			who = "any account at the console"
		}
		line := fmt.Sprintf("%s: %s, %s", k.file, who, shortList(found[k], 3))
		if k.sure {
			open = append(open, line)
		} else {
			unsure = append(unsure, line+" (depends on more than the account and the action)")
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
		Detection: "Reads the .rules files in /etc/polkit-1/rules.d and /usr/share/polkit-1/rules.d in the order polkit uses, and the .pkla files under /etc/polkit-1/localauthority where polkit still honours them. The rules are JavaScript; they are read, not run. Each rule is worked out for an ordinary account that no rule names and that is only in wide groups (" + strings.Join(broadGroups, ", ") + "), once logged in at the console and once from elsewhere, for actions that lead to root: pkexec, managing systemd units, a shell on the host, raw disk access, user administration, libvirt management, and unsigned packages or package sources. Fails when the answer is yes. A rule for a named account or a smaller group, such as wheel, sudo or libvirt, does not fail. When the answer depends on something this check cannot know, such as a helper program or the name of a unit, the result is incomplete and names the file to read. Rule files in /run, /usr/local and /var/lib are not read.",
		Fix:       "Open the listed file. Delete the rule, or make it test for a small group of administrators, for example  subject.isInGroup(\"wheel\") , and return polkit.Result.AUTH_ADMIN instead of YES so that a password is asked. Also test action.id for the one action that is needed. polkit reads changed files by itself. Keep a root session open while you test.",
		Verify:    "From an ordinary account:  pkcheck --action-id org.freedesktop.policykit.exec --process $$  answers that authentication is needed or that it is not authorized.",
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
			rules, odd := jsRules(files, pkla)
			var notes []string
			switch {
			case len(entries) == 0:
			case len(files) == 0: // polkit before 0.106 knows .pkla files only
				rules = append(rules, pkla)
			case !slices.ContainsFunc(files, func(f textFile) bool { return path.Base(f.Path) == pklaCompat }):
				notes = append(notes, "the .pkla files under "+polkitPkla+" are not used by this polkit, because "+pklaCompat+" is missing")
			}
			open, unsure := polkitGrants(rules)
			if len(open) > 0 {
				return []check.Result{check.FailR("polkit", "polkit lets accounts without special rights run root actions with no password", capLines(open, 25)...)}
			}
			for _, f := range odd {
				unsure = append(unsure, f+": a part of this file could not be understood")
			}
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
			trusted := map[int]bool{0: true}
			text, passwd := readState(ctx, s, "/etc/passwd")
			for _, l := range activeLines(text) {
				if f := strings.Split(l, ":"); len(f) > 2 && f[0] == "polkitd" {
					if uid, err := strconv.Atoi(f[2]); err == nil {
						trusted[uid] = true
					}
				}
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
