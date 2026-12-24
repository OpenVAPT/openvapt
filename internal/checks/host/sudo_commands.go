package host

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
	"github.com/openvapt/openvapt/internal/vulndb"
)

// Judging which commands a sudo rule allows. A rule that names one program is
// often meant as a limit, but many programs can start a shell, open any file
// or run another program, so the limit does not hold. Only the sudoers text
// already read by readSudoers, /etc/passwd and the installed version of apt
// are used.

// sudoRule is one command entry of a sudoers user specification, with the
// aliases resolved and the run-as list and tags that apply to it.
type sudoRule struct {
	File     string
	Who      string // the user or group as written, one entry per rule
	Command  string // "ALL", or a path with its arguments
	Negated  bool
	AsRoot   bool // the rule lets the command run as root
	NoExec   bool
	SetEnv   bool
	NoPasswd bool // the rule asks for no password
	AptPager bool // the installed apt shows its lists in a pager
}

var (
	sudoAliasLine = regexp.MustCompile(`^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|Cmd_Alias)\s+(.*)$`)
	sudoAliasName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	sudoTag       = regexp.MustCompile(`^(NO)?(PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW|INTERCEPT)\s*:\s*`)
	sudoOption    = regexp.MustCompile(`^(ROLE|TYPE|APPARMOR_PROFILE|PRIVS|LIMITPRIVS|NOTBEFORE|NOTAFTER|TIMEOUT|CWD|CHROOT)=("[^"]*"|\S+)\s*`)
	sudoDigest    = regexp.MustCompile(`^sha\d+:\S+\s+`)
	sudoTagName   = regexp.MustCompile(`^((NO)?(PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW|INTERCEPT)|sha\d+|%)$`)
	progVersion   = regexp.MustCompile(`^([A-Za-z_+-]+?)[0-9.]*(\.(basic|tiny|nox|gtk3|athena))?$`)
)

// splitSudoers splits at a separator outside quotes and parentheses, leaving
// characters escaped with a backslash alone.
func splitSudoers(s string, sep byte) []string {
	var out []string
	depth, start, quoted := 0, 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			depth--
		case c == sep && depth == 0:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

// splitSudoSpecs splits a line at the colons that start the next host list or
// alias definition. A colon inside parentheses, after a tag such as NOPASSWD,
// after a digest name or in an address does not do that.
func splitSudoSpecs(s string) []string {
	var out []string
	depth, start, quoted := 0, 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			depth--
		case c == ':' && depth == 0:
			before := strings.TrimRight(s[start:i], " \t")
			word := before[strings.LastIndexAny(before, " \t,=")+1:]
			spaced := len(before) < i-start || i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t')
			if sudoTagName.MatchString(word) || !spaced && !strings.HasPrefix(word, "/") {
				continue
			}
			out = append(out, before)
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

// sudoAliases collects the alias definitions of every file. sudo resolves
// them after reading everything, so order does not matter.
func sudoAliases(lines []sudoLine) map[string][]string {
	out := map[string][]string{}
	for _, l := range lines {
		m := sudoAliasLine.FindStringSubmatch(l.Text)
		if m == nil {
			continue
		}
		kind := strings.Replace(m[1], "Cmd_", "Cmnd_", 1)
		for _, def := range splitSudoSpecs(m[2]) {
			name, list, ok := strings.Cut(def, "=")
			if ok {
				out[kind+" "+strings.TrimSpace(name)] = splitSudoers(list, ',')
			}
		}
	}
	return out
}

// maxSudoExpansion bounds a list whose aliases contain each other many times.
const maxSudoExpansion = 5000

// expandSudo replaces alias names in a list, keeping negation.
func expandSudo(items []string, kind string, aliases map[string][]string, depth int) []string {
	var out []string
	for _, it := range items {
		if len(out) > maxSudoExpansion {
			break
		}
		neg := strings.HasPrefix(it, "!")
		name := strings.TrimSpace(strings.TrimLeft(it, "!"))
		members, ok := aliases[kind+" "+name]
		if !ok || depth > 8 || !sudoAliasName.MatchString(name) || name == "ALL" {
			out = append(out, it)
			continue
		}
		for _, m := range expandSudo(members, kind, aliases, depth+1) {
			switch {
			case neg && strings.HasPrefix(m, "!"):
				m = strings.TrimSpace(m[1:])
			case neg:
				m = "!" + m
			}
			out = append(out, m)
		}
	}
	return out
}

// sudoRules returns every command entry of every user specification.
func (v sudoersView) sudoRules() []sudoRule {
	aliases := sudoAliases(v.Lines)
	var out []sudoRule
	for _, l := range v.Lines {
		if strings.HasPrefix(l.Text, "Defaults") || sudoAliasLine.MatchString(l.Text) {
			continue
		}
		var who []string
		for _, spec := range splitSudoSpecs(l.Text) {
			parts := splitSudoers(spec, '=')
			if len(parts) < 2 {
				continue
			}
			if who == nil {
				// "alice, bob HOST": the first field is the user list once
				// the spaces after its commas are gone.
				left := regexp.MustCompile(`\s*,\s*`).ReplaceAllString(parts[0], ",")
				f := strings.Fields(left)
				if len(f) == 0 {
					continue
				}
				who = expandSudo(strings.Split(f[0], ","), "User_Alias", aliases, 0)
			}
			base := sudoRule{File: l.File, AsRoot: true}
			for _, item := range splitSudoers(strings.TrimSpace(spec[strings.Index(spec, "=")+1:]), ',') {
				if strings.HasPrefix(item, "(") {
					if end := strings.Index(item, ")"); end > 0 {
						base.AsRoot = sudoRunsAsRoot(item[1:end], aliases)
						item = strings.TrimSpace(item[end+1:])
					}
				}
				for {
					if m := sudoOption.FindString(item); m != "" {
						item = item[len(m):]
						continue
					}
					m := sudoTag.FindString(item)
					if m == "" {
						break
					}
					switch strings.TrimRight(m, ": \t") {
					case "NOEXEC":
						base.NoExec = true
					case "EXEC":
						base.NoExec = false
					case "SETENV":
						base.SetEnv = true
					case "NOSETENV":
						base.SetEnv = false
					case "NOPASSWD":
						base.NoPasswd = true
					case "PASSWD":
						base.NoPasswd = false
					}
					item = item[len(m):]
				}
				for _, c := range expandSudo([]string{item}, "Cmnd_Alias", aliases, 0) {
					r := base
					if strings.HasPrefix(c, "!") {
						r.Negated = true
						c = strings.TrimSpace(c[1:])
					}
					r.Command = strings.Join(strings.Fields(strings.ReplaceAll(strings.ReplaceAll(sudoDigest.ReplaceAllString(c, ""), `\,`, ","), `\=`, "=")), " ")
					if r.Command == "" {
						continue
					}
					for _, w := range who {
						if w == "root" || w == "#0" || strings.HasPrefix(w, "!") {
							continue
						}
						r.Who = w
						out = append(out, r)
					}
				}
			}
		}
	}
	return out
}

// sudoRunsAsRoot reads the "(users : groups)" part of a rule. An empty user
// list runs as the caller, so it does not give root's user id. As in sudo, the
// last entry that matches decides.
func sudoRunsAsRoot(runas string, aliases map[string][]string) bool {
	users, _, _ := strings.Cut(runas, ":")
	root := false
	for _, u := range expandSudo(splitSudoers(users, ','), "Runas_Alias", aliases, 0) {
		name := strings.TrimLeft(u, "! ")
		if name == "ALL" || name == "root" || name == "#0" {
			root = strings.Count(u[:len(u)-len(name)], "!")%2 == 0
		}
	}
	return root
}

func nameSet(names string) map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Fields(names) {
		out[n] = true
	}
	return out
}

var (
	// Editors open any file once they run, whatever file the rule names.
	sudoEditors = nameSet("vi vim rvim vimdiff view nvim nano rnano pico emacs ed ex joe jed mcedit micro kak hx visudo vipw vigr")
	// Pagers offer a command that starts a shell.
	sudoPagers = nameSet("less more most man screen tmux")
	// Consoles do too, unless the rule fixes the statement they run.
	sudoConsoles = nameSet("gdb ftp sftp mysql mariadb psql sqlite script irb")
	// These run a command, script or program that their arguments name.
	sudoRunners = nameSet("sh bash dash ash zsh ksh csh tcsh fish busybox python perl ruby lua node nodejs php tclsh expect java jshell R julia awk gawk mawk nawk sed env xargs find nmap strace ltrace watch time timeout nice nohup ionice setsid stdbuf taskset chroot unshare nsenter setpriv capsh flock socat nc ncat ssh scp rsync tar zip make cmake gcc cc git docker podman nerdctl ctr lxc lxd incus kubectl helm ansible ansible-playbook apt apt-get aptitude dpkg dpkg-query dnf yum rpm zypper apk pacman snap flatpak pip npm gem cargo crontab at batch run-parts start-stop-daemon systemd-run systemctl journalctl service pkexec su sudo doas runuser tcpdump ip openssl modprobe insmod ldconfig logrotate update-alternatives")
	// These write any file, or change who may, when the arguments are free.
	sudoWriters = nameSet("cp mv dd tee install ln chmod chown chgrp setfacl setcap mount useradd usermod groupadd groupmod gpasswd adduser addgroup passwd chpasswd curl wget truncate patch cpio unzip")
	// These print any file, such as the password hashes.
	sudoReaders = nameSet("cat tac nl head tail od xxd hexdump strings base32 base64 cut sort uniq paste diff cmp comm grep egrep fgrep zcat zgrep jq")
	// Of the runners, these open a prompt even without any argument.
	sudoPrompts = nameSet("sh bash dash ash zsh ksh csh tcsh fish python lua node nodejs php tclsh jshell R julia su")
	// A console with one of these runs that statement or file and ends.
	sudoFixedStatement = regexp.MustCompile(`(^|\s)(-e|-c|-f|-b|--execute|--command|--file|--batch)`)
)

// sudoCommandWeakness says why one allowed command is no real limit, or "".
func sudoCommandWeakness(r sudoRule) string {
	prog, args, hasArgs := strings.Cut(r.Command, " ")
	args = strings.TrimSpace(args)
	if path.Base(prog) == "sudoedit" {
		return sudoeditWeakness(args)
	}
	switch {
	case !strings.HasPrefix(prog, "/"):
		return "" // ALL, list, or a regular expression (see sudoRegexRules)
	case strings.HasSuffix(prog, "/"):
		return "allows every program in the folder"
	case strings.ContainsAny(prog, "*?["):
		return "the program name holds a wildcard"
	}
	name := path.Base(prog)
	if m := progVersion.FindStringSubmatch(name); m != nil {
		name = m[1]
	}
	free := !hasArgs || args == ""
	// Only * reaches past one character; ? and [0-9] stand for exactly one.
	wild := strings.Contains(args, "*") && !strings.HasPrefix(args, "^")
	none := args == `""`
	switch {
	case sudoEditors[name]:
		return name + " is an editor, which can open and write any file as root (sudoedit is made for this)"
	case sudoPagers[name] && !r.NoExec:
		return name + " can start a shell from its own prompt"
	case sudoConsoles[name] && !r.NoExec && (free || wild || !sudoFixedStatement.MatchString(args)):
		return name + " can start a shell from its own prompt"
	case none && sudoPrompts[name]:
		return name + " opens a prompt that runs any command"
	case (free || wild) && sudoRunners[name]:
		return name + " can run any command through its arguments, which the rule leaves open"
	case (free || wild) && sudoWriters[name]:
		return name + " can change any file through its arguments, which the rule leaves open"
	case name == "git" && !r.NoExec && gitPages(args):
		return "git shows this in a pager, which can start a shell (add --no-pager)"
	case name == "git" && !r.NoExec && gitOpensEditor(args):
		return "git opens an editor for this, which can start a shell"
	case aptNames[name] && !r.NoExec && aptPages.MatchString(args) && !strings.Contains(args, "--no-pager"):
		return name + " shows this in a pager, which can start a shell"
	case name == "apt" && r.AptPager && !r.NoExec && aptLists[aptSubcommand(args)] && !aptPagerOff.MatchString(args):
		return "this version of apt shows its lists in a pager, which can start a shell (use apt-get, apt-cache or dpkg-query, or add -o Pager=0)"
	case aptNames[name] && !r.NoExec && aptAsks.MatchString(args) && !aptQuiet.MatchString(args):
		return name + " can stop at a question about a changed configuration file, which offers a shell"
	case free && sudoReaders[name]:
		return name + " can print any file through its arguments, which the rule leaves open"
	case wild:
		return "the arguments hold a wildcard, which also matches spaces and further arguments"
	case r.SetEnv:
		return "SETENV lets the caller set variables that change what the program loads"
	}
	return ""
}

// Subcommands that show their result in a pager, or that ask questions, even
// when the rule fixes every argument.
var (
	gitShows   = nameSet("log diff range-diff show blame annotate shortlog reflog grep help whatchanged")
	gitLists   = regexp.MustCompile(`^(branch|tag)\s(.*\s)?(-l|--(list|contains|no-contains|merged|no-merged|points-at))\b|^tag\s(.*\s)?-n\d*(\s|$)|^config\s(.*\s)?(-l|--list|--get-(all|regexp|urlmatch))(\s|$)|^config\s+(list|get)\b|^stash\s+(list|show)\b|^format-patch\s(.*\s)?--stdout\b`)
	gitChanges = regexp.MustCompile(`^(-[a-z]*[dDmMcCu]|--(delete|move|copy|show-current|unset-upstream|set-upstream-to|edit-description|file|message)(=.*)?)$`)
	// These open an editor, which can start a shell.
	gitEdits   = regexp.MustCompile(`^config\s(.*\s)?(-e|--edit)(\s|$)|^config\s+edit(\s|$)|^branch\s(.*\s)?--edit-description\b|^rebase\s(.*\s)?(-i|--interactive)(\s|$)|^(commit|notes\s+(add|edit)|tag\s(.*\s)?(-[as]|--annotate|--sign))(\s|$)`)
	gitMessage = regexp.MustCompile(`(^|\s)(-[aefinopqsvz]*[mFC]\S*|--(message|file|reuse-message|fixup|no-edit|dry-run)(=\S*)?(\s|$))`)
	aptNames   = nameSet("apt apt-get aptitude dpkg dpkg-query")
	aptPages   = regexp.MustCompile(`(^|\s)(changelog|-l|--list)(\s|$)`)
	// apt 2.9.18 and later show these in a pager too (private-output.cc).
	aptLists    = nameSet("list search show showsrc policy")
	aptPagerOff = regexp.MustCompile(`(?i)(^|[\s:=]|-o)Pager=(0|no|false|off|without|disable)(\s|$)`)
	aptVersion  = regexp.MustCompile(`(?m)^Package: apt\n(?:.+\n)*?Version: (\S+)`)
	// Options that only simulate or download, or that answer the question.
	aptQuiet = regexp.MustCompile(`--force-conf(old|new)\b|(^|\s)(-s|-d|--simulate|--just-print|--dry-run|--recon|--no-act|--download-only)(\s|$)`)
	aptAsks  = regexp.MustCompile(`(^|\s)(upgrade|dist-upgrade|full-upgrade|safe-upgrade|install|reinstall|-i|--install|--configure)(\s|$)`)
	// Whoever edits one of these is root soon after.
	rootFiles = regexp.MustCompile(`(^|\s)/(root|boot|bin|sbin|lib|lib64|usr/(bin|sbin|lib|lib64|libexec|local/s?bin)|etc/(sudoers|sudoers\.d|passwd|shadow|group|gshadow|crontab|cron\.[a-z]+|profile|profile\.d|environment|ld\.so\.[a-z.]+|pam\.d|systemd|init\.d))(/|\s|$)`)
)

// gitPages reports whether a git command shows its result in a pager.
func gitPages(args string) bool {
	f, pager := gitCommand(args)
	return pager == "on" || pager == "" && len(f) > 0 && (gitShows[f[0]] || gitLists.MatchString(strings.Join(f, " ")) ||
		(f[0] == "branch" || f[0] == "tag") && gitNamesNothing(f[1:]))
}

// gitOpensEditor reports whether a git command starts the editor of whoever
// runs it, for a setting or for a message that the rule does not give.
func gitOpensEditor(args string) bool {
	f, _ := gitCommand(args)
	text := strings.Join(f, " ")
	return gitEdits.MatchString(text) && (f[0] == "config" || f[0] == "branch" || f[0] == "rebase" || !gitMessage.MatchString(text))
}

// gitCommand returns the subcommand and what follows it, and whether an option
// before it turns the pager "on" or "off".
func gitCommand(args string) (f []string, pager string) {
	f = strings.Fields(args)
	for len(f) > 0 && strings.HasPrefix(f[0], "-") {
		switch f[0] {
		case "--no-pager", "-P":
			pager = "off"
		case "--paginate", "-p":
			pager = "on"
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace": // with a value
			f = f[1:]
		}
		if len(f) > 0 {
			f = f[1:]
		}
	}
	return f, pager
}

// gitNamesNothing reports whether git branch or git tag gets options only, and
// none that does something else, so that it lists what there is.
func gitNamesNothing(args []string) bool {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") && (i == 0 || args[i-1] != "--sort" && args[i-1] != "--format") || gitChanges.MatchString(a) {
			return false
		}
	}
	return true
}

// sudoeditWeakness judges the files a rule lets a user edit with sudoedit.
func sudoeditWeakness(files string) string {
	star := strings.Contains(files, "*")
	if !strings.HasPrefix(files, "^") {
		f := strings.Fields(files)
		for i := range f {
			f[i] = path.Clean(f[i]) // /etc//shadow and /etc/x/../shadow are /etc/shadow
		}
		files = strings.Join(f, " ")
	}
	switch {
	case files == "":
		return "sudoedit can change any file, because the rule names none"
	case strings.HasPrefix(files, "^"):
		return "" // see sudoRegexRules
	case rootFiles.MatchString(files):
		return "whoever can edit this file can give themselves root"
	case star:
		return "the arguments hold a wildcard, which also matches spaces and further arguments"
	case canNameRootFile(files):
		return "the wildcard in the file name can also stand for a file that decides who is root"
	}
	return ""
}

// rootPaths are the paths of rootFiles written out.
var rootPaths = strings.Fields(`/root /boot /bin /sbin /lib /lib64 /usr/bin /usr/sbin /usr/lib /usr/lib64 /usr/libexec /usr/local/bin /usr/local/sbin
	/etc/sudoers /etc/sudoers.d /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily
	/etc/cron.weekly /etc/cron.monthly /etc/cron.allow /etc/cron.deny /etc/profile /etc/profile.d /etc/environment /etc/ld.so.conf /etc/ld.so.conf.d
	/etc/ld.so.preload /etc/ld.so.cache /etc/pam.d /etc/systemd /etc/init.d`)

var (
	sudoBracket = regexp.MustCompile(`\[[!^]?\]?(\[[:.=][^\]]*\]|[^\]])*\]`)
	// A set that can hold more than the few characters it names.
	sudoWideSet = regexp.MustCompile(`^\[[!^]|\[[:.=]|\s`)
)

// canNameRootFile reports whether file names with ? or [ in them can stand for
// one of rootPaths or something below it. As in sudo, each stands for one
// character that is not a slash. ? can be a space, so that a second file name
// follows, and a folder name made of ? can be "." or "..".
func canNameRootFile(files string) bool {
	if !strings.ContainsAny(files, "?[") {
		return false
	}
	files = strings.ReplaceAll(files, `\:`, ":")
	unclear := strings.Contains(sudoBracket.ReplaceAllString(files, ""), "[")
	files = sudoBracket.ReplaceAllStringFunc(files, func(set string) string {
		unclear = unclear || strings.Contains(set, "/")
		if sudoWideSet.MatchString(set) {
			return "?"
		}
		set = strings.Replace(set, "[]", `[\]`, 1)
		if _, err := path.Match(set, "x"); err != nil {
			return "?" // a form that Go does not read, such as [-_]
		}
		return set
	})
	if unclear {
		return true
	}
	names := append(strings.Fields(files), strings.Fields(strings.ReplaceAll(files, "?/", "? /"))...)
	for _, name := range slices.Clone(names) {
		parts := strings.Split(name, "/")
		all := slices.Clone(parts)
		for i, p := range parts {
			if strings.Contains(p, "?") && len(p) <= 2 && strings.Trim(p, "?.") == "" {
				up := slices.Clone(parts)
				up[i] = "..."[:len(p)]
				all[i] = up[i]
				names = append(names, path.Clean(strings.Join(up, "/")))
			}
		}
		names = append(names, path.Clean(strings.Join(all, "/")))
	}
	return slices.ContainsFunc(names, func(name string) bool {
		parts := strings.Split(name, "/")
		return rootFiles.MatchString(name) || slices.ContainsFunc(rootPaths, func(p string) bool {
			n := strings.Count(p, "/") + 1
			if len(parts) < n {
				return false
			}
			ok, err := path.Match(strings.Join(parts[:n], "/"), p)
			return ok || err != nil
		})
	})
}

// sudoRuleWeaknesses judges every rule. A user who may run everything already
// is left out, because a narrower rule adds nothing to that.
func sudoRuleWeaknesses(rules []sudoRule, service map[string]bool) []string {
	// The last match wins, so a "!command" takes something away from an ALL
	// of the same user that stands before it, in the same rule or an earlier one.
	unlimited := map[string]bool{}
	excluded := map[string][]string{}
	for _, r := range rules {
		switch {
		case !r.AsRoot:
		case r.Command == "ALL" && !r.Negated:
			unlimited[r.Who] = true
			delete(excluded, r.Who)
		case r.Negated && r.Command != "ALL" && (unlimited[r.Who] || len(excluded[r.Who]) > 0):
			excluded[r.Who] = append(excluded[r.Who], r.Command)
			unlimited[r.Who] = false
		case r.Negated && r.Command == "ALL":
			unlimited[r.Who] = false
			delete(excluded, r.Who)
		}
	}
	seen := map[string]bool{}
	var bad []string
	add := func(r sudoRule, text string) {
		line := fmt.Sprintf("%s: %s: %s", r.File, r.Who, text)
		if !seen[line] {
			seen[line] = true
			bad = append(bad, line)
		}
	}
	for _, r := range rules {
		if !r.AsRoot || r.Negated {
			continue
		}
		if r.Command == "ALL" {
			switch {
			case len(excluded[r.Who]) > 0:
				add(r, "allows ALL except a list ("+strings.Join(excluded[r.Who], ", ")+"): a copy of an excluded program under another name still runs")
			case service[r.Who]:
				add(r, "a service account may run every command as root")
			}
			continue
		}
		if unlimited[r.Who] {
			continue
		}
		if why := sudoCommandWeakness(r); why != "" {
			add(r, r.Command+": "+why)
		}
	}
	sort.Strings(bad)
	return bad
}

// sudoRegexRules lists the root commands written as a regular expression
// (sudo 1.9.10 and later). They are not judged.
func sudoRegexRules(rules []sudoRule) []string {
	var out []string
	for _, r := range rules {
		if r.AsRoot && !r.Negated && (strings.HasPrefix(r.Command, "^") || strings.Contains(r.Command, " ^")) {
			out = append(out, r.File+": "+r.Who+": "+r.Command)
		}
	}
	return out
}

// aptSubcommand returns the first word that is no option or value of one.
func aptSubcommand(args string) string {
	value := false
	for _, f := range strings.Fields(args) {
		switch {
		case value:
			value = false
		case strings.HasPrefix(f, "-"):
			value = slices.Contains([]string{"-o", "--option", "-c", "--config-file", "-t", "--target-release", "--default-release"}, f)
		default:
			return f
		}
	}
	return ""
}

// aptPager reports whether the installed apt is one that opens a pager for its
// lists. A version that is not found in the package list counts as one.
func aptPager(ctx context.Context, s sys.System) bool {
	text, _, ok := readText(ctx, s, "/var/lib/dpkg/status")
	if !ok {
		return false
	}
	m := aptVersion.FindStringSubmatch(text)
	return m == nil || vulndb.DebianCompare(m[1], "2.9.18") >= 0
}

// serviceAccounts returns the system accounts (user id 1 up to uidMin) other
// than those a person logs in with.
func serviceAccounts(ctx context.Context, s sys.System) map[string]bool {
	out := map[string]bool{}
	text, _, ok := readText(ctx, s, "/etc/passwd")
	if !ok {
		return out
	}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		if uid, ok := atoi(f[2]); ok && uid > 0 && uid < 1000 {
			out[f[0]], out["#"+f[2]] = true, true
		}
	}
	return out
}

func init() {
	check.Register(&check.Check{
		ID:        "HOST-SUDO-004",
		Title:     "Sudo Command Limits That Can Be Bypassed",
		Domain:    check.DomainHost,
		Severity:  check.High,
		Category:  check.CatIdentity,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
		Summary:   "Checks sudo rules that look limited to certain commands but still give full root access.",
		Rationale: "A rule that allows one program as root is only a limit when that program cannot do anything else. Editors open any file, pagers and database consoles start a shell, and tools such as find, tar, python or docker run whatever their arguments say. A list of forbidden commands does not help either: the sudoers manual itself warns that a user can copy an excluded program to another name. Whoever takes over such an account becomes root.",
		Detection: "Reads /etc/sudoers and every file it includes, resolves the user, run-as and command aliases, and judges each command that may run as root. Reports ALL combined with ! exclusions; ALL given to a system account (user id below 1000); editors, and pagers or database consoles without NOEXEC; shells, interpreters, package managers, container tools and similar programs, and tools that write files, when the rule leaves their arguments open or uses * in them; tools that print files, when the arguments are open; any other * in arguments and any wildcard in a path; git subcommands that open a pager; git config --edit, branch --edit-description, rebase -i, and commit, notes and annotated tags without a message, which open an editor; and apt or dpkg commands that open a pager (since apt 2.9.18 also apt list, search, show and policy; the installed version is read from /var/lib/dpkg/status), or that can stop at a question offering a shell, unless NOEXEC or an option prevents it; sudoedit without a file, with a * in the file name, or for a file that decides who is root, such as /etc/sudoers, also when ? or [ ] can stand for it; a whole folder; and SETENV on a limited command. The programs come from a list in the source code, so a program that is not on it, such as one of your own, is not judged. A fixed  systemctl  or  journalctl  command is not reported, because systemd 247 and later start their pager in a mode without a shell; on an older version add --no-pager. Commands written as a regular expression are reported as Incomplete. A user or group that already has ALL is not reported again for a narrower rule. The rule text is judged as written: host lists are not evaluated, and whether a named program exists is not checked.",
		Fix:       "Give the exact command with fixed arguments, for example  /usr/bin/systemctl restart shop.service . For editing, use sudoedit with the exact file instead of an editor. For anything that needs choices, allow a small root-owned script that checks its input. Replace  ALL, !command  lists with a list of what is allowed. Edit with visudo and test from a second session.",
		Verify:    "sudo -l -U <user>  lists only commands with fixed arguments, and re-run this check.",
		Refs: []check.Ref{refSudoers,
			{Title: "GTFOBins, programs that can bypass local restrictions", URL: "https://gtfobins.github.io/"},
			{Title: "MITRE ATT&CK T1548.003, Abuse Elevation Control Mechanism: Sudo and Sudo Caching", URL: "https://attack.mitre.org/techniques/T1548/003/"}},
		Standards: check.Standards{CWE: []string{"CWE-250", "CWE-184"}, NIST: []string{"AC-6", "AC-6(1)", "CM-7"}, CISTopic: "Restrict administrator privileges (CIS Controls v8.1 5.4)"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			v := readSudoers(ctx, s)
			if !v.Found {
				return []check.Result{check.SkipR("/etc/sudoers", "Not readable (run as root for this check)")}
			}
			rules := v.sudoRules()
			for i, pager := 0, aptPager(ctx, s); i < len(rules); i++ {
				rules[i].AptPager = pager
			}
			if bad := sudoRuleWeaknesses(rules, serviceAccounts(ctx, s)); len(bad) > 0 {
				return []check.Result{check.FailR("/etc/sudoers", "Sudo rules meant as a limit can give full root access", bad...)}
			}
			if re := sudoRegexRules(rules); len(re) > 0 {
				return []check.Result{check.IncompleteR("/etc/sudoers", "Sudo rules use regular expressions, which are not judged; review them by hand", re...)}
			}
			if len(v.Unreadable) > 0 {
				return []check.Result{check.IncompleteR("/etc/sudoers", "Some sudoers files could not be read", v.Unreadable...)}
			}
			return []check.Result{check.PassR("/etc/sudoers", fmt.Sprintf("%d sudo command rule(s) read; none names a program on the list of known ways around a limit", len(rules)))}
		},
	})
}
