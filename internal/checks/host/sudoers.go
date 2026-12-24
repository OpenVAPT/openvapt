package host

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// A small sudoers reader shared by the sudo checks. It follows the files
// sudo itself reads: /etc/sudoers, then every @include and @includedir
// (also written #include and #includedir) in the order met. As sudoers(5)
// says, a directory include reads the files in sorted order and skips names
// that end in ~ or contain a dot. Nothing is executed and sudo is never run.

var refSudoers = check.Ref{Title: "sudoers(5) manual", URL: "https://www.sudo.ws/docs/man/sudoers.man/"}

// sudoLine is one active (non-comment) sudoers line with continuation
// lines joined.
type sudoLine struct {
	File string
	Text string
}

// sudoDefault is one parameter of a Defaults line.
type sudoDefault struct {
	File    string
	Scope   string // "" for every user, or the binding such as ":deploy" or "@host"
	Name    string
	Negated bool   // written !name
	Op      string // "", "=", "+=" or "-="
	Value   string
}

type sudoersView struct {
	Lines      []sudoLine
	Files      []string // every file read, in order
	Unreadable []string // files that exist but could not be read fully
	Found      bool     // at least one file was read
}

var sudoComment = regexp.MustCompile(`\s#(\D|$)`)

// readSudoers reads /etc/sudoers and what it includes.
func readSudoers(ctx context.Context, s sys.System) sudoersView {
	var v sudoersView
	seen := map[string]bool{}
	var read func(p string, depth int)
	read = func(p string, depth int) {
		if seen[p] {
			return
		}
		if depth > 8 {
			v.Unreadable = append(v.Unreadable, p)
			return
		}
		seen[p] = true
		text, st := readState(ctx, s, p)
		switch st {
		case fileMissing:
			return
		case fileUnreadable:
			v.Unreadable = append(v.Unreadable, p)
			return
		}
		v.Found = true
		v.Files = append(v.Files, p)
		joined := strings.ReplaceAll(text, "\\\n", " ")
		for _, raw := range strings.Split(joined, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" {
				continue
			}
			f := strings.Fields(line)
			switch f[0] {
			case "@include", "#include", "@includedir", "#includedir":
				if len(f) < 2 {
					continue
				}
				target := strings.Trim(f[1], `"`)
				if strings.Contains(target, "%") {
					v.Unreadable = append(v.Unreadable, target) // host name escapes are not expanded
					continue
				}
				if !strings.HasPrefix(target, "/") {
					target = path.Join(path.Dir(p), target)
				}
				if strings.HasSuffix(f[0], "dir") {
					files, err := sudoersDirFiles(s, target)
					if err != nil {
						v.Unreadable = append(v.Unreadable, target)
					}
					for _, inc := range files {
						read(inc, depth+1)
					}
				} else {
					read(target, depth+1)
				}
				continue
			}
			if strings.HasPrefix(line, "#") {
				// "#1000 ALL=..." names a user by uid; anything else is a comment.
				if len(line) < 2 || line[1] < '0' || line[1] > '9' {
					continue
				}
			}
			// A # before a number names a user or group by its id.
			if m := sudoComment.FindStringIndex(line); m != nil && m[0] > 0 && !strings.Contains(line[:m[0]], `"`) {
				line = strings.TrimSpace(line[:m[0]])
			}
			v.Lines = append(v.Lines, sudoLine{File: p, Text: line})
		}
	}
	read("/etc/sudoers", 0)
	return v
}

// sudoersDirFiles lists the files sudo reads from an include directory:
// sorted, without names that end in ~ or contain a dot.
func sudoersDirFiles(s sys.System, dir string) ([]string, error) {
	files, err := s.Glob(strings.TrimSuffix(dir, "/") + "/*")
	sort.Strings(files)
	var out []string
	for _, f := range files {
		b := path.Base(f)
		if strings.HasSuffix(b, "~") || strings.Contains(b, ".") {
			continue
		}
		out = append(out, f)
	}
	return out, err
}

// defaults returns every Defaults parameter in file order.
func (v sudoersView) defaults() []sudoDefault {
	var out []sudoDefault
	for _, l := range v.Lines {
		if !strings.HasPrefix(l.Text, "Defaults") {
			continue
		}
		rest := l.Text[len("Defaults"):]
		scope := ""
		if rest != "" && strings.ContainsRune(":@!>", rune(rest[0])) {
			i := strings.IndexAny(rest, " \t")
			if i < 0 {
				continue
			}
			scope, rest = rest[:i], rest[i:]
		} else if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
			continue // not a Defaults line (for example a user called Defaultsx)
		}
		for _, item := range splitSudoList(rest) {
			d := sudoDefault{File: l.File, Scope: scope}
			switch {
			case strings.Contains(item, "+="):
				d.Op = "+="
			case strings.Contains(item, "-="):
				d.Op = "-="
			case strings.Contains(item, "="):
				d.Op = "="
			}
			name := item
			if d.Op != "" {
				i := strings.Index(item, d.Op)
				name, d.Value = item[:i], strings.Trim(strings.TrimSpace(item[i+len(d.Op):]), `"`)
			}
			name = strings.TrimSpace(name)
			if strings.HasPrefix(name, "!") {
				d.Negated = true
				name = strings.TrimSpace(name[1:])
			}
			if name == "" {
				continue
			}
			d.Name = name
			out = append(out, d)
		}
	}
	return out
}

// splitSudoList splits a Defaults parameter list at commas outside quotes.
func splitSudoList(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
			cur.WriteRune(r)
		case r == ',' && !quoted:
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		out = append(out, t)
	}
	return out
}

// sudoRiskyEnv lists environment variables that change which code a
// program loads or runs. Keeping them across sudo hands that choice to the
// calling user.
var sudoRiskyEnv = []string{"LD_", "PYTHONPATH", "PYTHONSTARTUP", "PERL5LIB", "PERLLIB", "PERL5OPT", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "NODE_PATH", "BASH_ENV", "ENV", "IFS", "CDPATH", "GCONV_PATH"}

func sudoRiskyEnvNames(value string) []string {
	var hits []string
	for _, name := range strings.Fields(strings.Trim(value, `"`)) {
		for _, r := range sudoRiskyEnv {
			if name == r || name == "*" || strings.HasSuffix(r, "_") && strings.HasPrefix(name, r) {
				hits = append(hits, name)
				break
			}
		}
	}
	return hits
}

// sudoDangerousDefaults lists the Defaults settings HOST-SUDO-002 reports.
func sudoDangerousDefaults(defs []sudoDefault) []string {
	var bad []string
	where := func(d sudoDefault) string {
		if d.Scope != "" {
			return " (Defaults" + d.Scope + " in " + d.File + ")"
		}
		return " (" + d.File + ")"
	}
	// sudo applies Defaults in file order, so for a flag or a single value
	// the last line of each scope is the one in force. env_keep is a list
	// that every line adds to or takes from, so each of its lines counts.
	last := map[string]int{}
	for i, d := range defs {
		last[d.Scope+"\x00"+d.Name] = i
	}
	for i, d := range defs {
		if d.Name != "env_keep" && last[d.Scope+"\x00"+d.Name] != i {
			continue
		}
		switch d.Name {
		case "authenticate":
			if d.Negated {
				bad = append(bad, "!authenticate: sudo asks for no password"+where(d))
			}
		case "env_reset":
			if d.Negated {
				bad = append(bad, "!env_reset: the caller's whole environment is passed to root commands"+where(d))
			}
		case "timestamp_timeout":
			n, err := strconv.ParseFloat(strings.TrimSpace(d.Value), 64)
			switch {
			case d.Op != "=" || err != nil:
			case n < 0:
				bad = append(bad, "timestamp_timeout="+d.Value+": the password is asked once and never again until reboot"+where(d))
			case n > 15:
				bad = append(bad, "timestamp_timeout="+d.Value+": a sudo session stays open for more than 15 minutes"+where(d))
			}
		case "env_keep":
			if d.Negated || d.Op == "-=" {
				continue
			}
			if hits := sudoRiskyEnvNames(d.Value); len(hits) > 0 {
				bad = append(bad, "env_keep keeps "+strings.Join(hits, ", ")+": the caller chooses code that root programs load"+where(d))
			}
		}
	}
	return bad
}

func init() {
	check.Register(&check.Check{
		ID:        "HOST-SUDO-002",
		Title:     "Dangerous sudo Defaults",
		Domain:    check.DomainHost,
		Severity:  check.Medium,
		Category:  check.CatIdentity,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N",
		Summary:   "Checks the sudoers Defaults lines for settings that remove the password prompt, keep sudo sessions open for a long time or pass the caller's environment to root commands.",
		Rationale: "sudo's protections are its password prompt, its short session and its clean environment. Defaults !authenticate removes the prompt, a negative or long timestamp_timeout leaves an unlocked terminal able to run root commands, and !env_reset or env_keep with variables such as LD_PRELOAD or PYTHONPATH lets the calling user choose code that a root program then loads.",
		Detection: "Reads /etc/sudoers and every file it includes (@include and @includedir, skipping names that end in ~ or contain a dot, as sudo does) and inspects each Defaults parameter, with or without a user, host or command binding. For a flag or a single value, the last line of each binding is the one judged, as sudo applies them in order. Reports !authenticate, !env_reset, timestamp_timeout below 0 or above 15 minutes (the sudo default is 5), and env_keep entries naming LD_*, PYTHONPATH, PERL5LIB, RUBYLIB, NODE_OPTIONS, BASH_ENV, ENV, IFS and similar loader or interpreter variables. Skipped when sudoers cannot be read (it needs root).",
		Fix:       "Edit with visudo (never a plain editor): remove the listed parameters, or set  Defaults timestamp_timeout=5  and  Defaults env_reset . Keep only harmless variables in env_keep (for example LANG, TZ, DISPLAY). Check a sudo command from a second session before closing the first.",
		Verify:    "sudo -V | grep -E 'Authentication timestamp timeout|Reset the environment'  (as root), and  grep -rE '^Defaults' /etc/sudoers /etc/sudoers.d",
		Refs:      []check.Ref{refSudoers, {Title: "MITRE ATT&CK T1548.003, Abuse Elevation Control Mechanism: Sudo and Sudo Caching", URL: "https://attack.mitre.org/techniques/T1548/003/"}},
		Standards: check.Standards{CWE: []string{"CWE-306", "CWE-613", "CWE-426"}, NIST: []string{"AC-6", "IA-11", "CM-6"}, CISTopic: "Sudo re-authentication and timeout (CIS Controls v8.1 5.4)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			v := readSudoers(ctx, s)
			if !v.Found {
				return []check.Result{check.SkipR("/etc/sudoers", "Not readable (run as root for this check)")}
			}
			if bad := sudoDangerousDefaults(v.defaults()); len(bad) > 0 {
				return []check.Result{check.FailR("/etc/sudoers", "sudo Defaults weaken its password prompt, session limit or environment handling", bad...)}
			}
			if len(v.Unreadable) > 0 {
				return []check.Result{check.IncompleteR("/etc/sudoers", "Some sudoers files could not be read", v.Unreadable...)}
			}
			return []check.Result{check.PassR("/etc/sudoers", fmt.Sprintf("No dangerous Defaults in %d sudoers file(s)", len(v.Files)))}
		},
	})

	check.Register(&check.Check{
		ID:        "HOST-SUDO-003",
		Title:     "sudoers Files Owned or Writable by Non-Root Users",
		Domain:    check.DomainHost,
		Severity:  check.High,
		Category:  check.CatAccess,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks that /etc/sudoers, /etc/sudoers.d and the files inside it belong to root and cannot be written by group or others.",
		Rationale: "Whoever can change a sudoers file, or add one to /etc/sudoers.d, can give themselves root with one line. sudo refuses files with the wrong owner or a world-writable mode, but a group-writable folder or file is accepted by many builds and is enough for a member of that group.",
		Detection: "Stats /etc/sudoers, /etc/sudoers.d and each file in it (metadata only; symbolic links are resolved and the file they point to is judged) and fails when the owner is not uid 0 or the group or other write bit is set. Skipped when none of them exists.",
		Fix:       "chown root:root /etc/sudoers /etc/sudoers.d /etc/sudoers.d/* ; chmod 0440 /etc/sudoers /etc/sudoers.d/* ; chmod 0750 /etc/sudoers.d . Then run  visudo -c  to confirm sudo still accepts every file, and review the contents for lines you did not add.",
		Verify:    "stat -c '%a %U:%G %n' /etc/sudoers /etc/sudoers.d /etc/sudoers.d/*  shows root and no group or other write bit;  visudo -c  reports the files as parsed OK.",
		Refs:      []check.Ref{refSudoers, {Title: "MITRE ATT&CK T1548.003, Abuse Elevation Control Mechanism: Sudo and Sudo Caching", URL: "https://attack.mitre.org/techniques/T1548/003/"}},
		Standards: check.Standards{CWE: []string{"CWE-732"}, NIST: []string{"AC-3", "AC-6", "CM-5"}, CISTopic: "Sudo configuration file permissions (CIS Controls v8.1 5.4)"},
		Run: check.Careful(func(_ context.Context, s sys.System) []check.Result {
			paths := []string{"/etc/sudoers", "/etc/sudoers.d"}
			more, _ := s.Glob("/etc/sudoers.d/*")
			sort.Strings(more)
			paths = append(paths, more...)
			var bad []string
			seen := 0
			for _, p := range paths {
				st, ok := statEffective(s, p)
				if !ok || !isFileOrDir(st) {
					continue
				}
				seen++
				switch {
				case st.UID != 0:
					bad = append(bad, fmt.Sprintf("%s uid=%d %s (not owned by root)", perm(st.Mode), st.UID, p))
				case st.Mode.Perm()&0o022 != 0:
					bad = append(bad, fmt.Sprintf("%s %s (writable by group or others)", perm(st.Mode), p))
				}
			}
			if seen == 0 {
				return []check.Result{check.SkipR("/etc/sudoers", "sudo is not installed")}
			}
			if len(bad) > 0 {
				return []check.Result{check.FailR("/etc/sudoers", "sudoers files can be changed by non-root users", bad...)}
			}
			return []check.Result{check.PassR("/etc/sudoers", fmt.Sprintf("%d sudoers path(s) are owned by root and not writable by others", seen))}
		}),
	})
}
