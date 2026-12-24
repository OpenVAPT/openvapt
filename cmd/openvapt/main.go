// Command openvapt is an academic, read-only vulnerability self-assessment
// tool. It only ever examines the machine it runs on.
//
//	openvapt scan       assess this machine and write a local report
//	openvapt demo       scan the built-in simulated lab servers (safe anywhere)
//	openvapt checks     list every check
//	openvapt explain    show the full documentation of one check
//	openvapt learn      the OpenVAPT Academy course, offline
//	openvapt plan       list what to fix first, from a report
//	openvapt diff       compare two reports (what was fixed, what is new)
//	openvapt verify     confirm a signed report was not edited
//	openvapt terms      print the terms of use
//	openvapt version    print version information
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/academy"
	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/all"
	"github.com/openvapt/openvapt/internal/engine"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/redact"
	"github.com/openvapt/openvapt/internal/report"
	"github.com/openvapt/openvapt/internal/sign"
	"github.com/openvapt/openvapt/internal/sys"
	"github.com/openvapt/openvapt/internal/terms"
	"github.com/openvapt/openvapt/internal/version"
	"github.com/openvapt/openvapt/internal/vulndb"
)

// termsText renders the positioning and acknowledgements from package terms,
// the same text the website shows before download.
func termsText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "OpenVAPT - Terms of Use and Acknowledgements, version %s\n", terms.Version)
	fmt.Fprintf(&b, "Full text: https://openvapt.com/legal/eula.html\n\n%s\n\n", terms.Tagline)
	for _, p := range terms.Pillars {
		fmt.Fprintf(&b, "  * %s: %s\n", p.Title, p.Text)
	}
	b.WriteString("\nBy continuing you confirm each statement below:\n\n")
	for i, a := range terms.Acknowledgements {
		fmt.Fprintf(&b, " %d. %s\n", i+1, a)
	}
	return b.String()
}

func main() {
	if len(os.Args) < 2 {
		usage(os.Stdout)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	c := lookup(os.Args[1])
	var err error
	switch {
	case c == nil:
		err = unknownCommand(os.Args[1])
	case c.Name != "help" && wantsHelp(os.Args[2:]):
		commandHelp(os.Stdout, c)
	default:
		err = c.Run(ctx, os.Args[2:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "openvapt:", err)
		code := 5
		var ee *exitError
		if errors.As(err, &ee) {
			code = ee.code
		}
		os.Exit(code)
	}
}

func cmdVulndb() error {
	h, err := vulndb.EmbeddedHeader()
	if err != nil {
		return err
	}
	db := vulndb.Snapshot{Header: h}
	fmt.Println(db.Notice())
	fmt.Printf("Fixture: %t\nAdvisories: %d\nAffected: %d\n", db.Header.Fixture, db.Header.Counts.Advisories, db.Header.Counts.Affected)
	for _, src := range db.Header.Sources {
		fmt.Printf("%s - %s - licence: %s\n", src.Name, src.URL, src.Licence)
	}
	return nil
}

func cmdVersion() {
	fmt.Printf("OpenVAPT %s (commit %s, %s/%s)\nChannel: %s\n%s\nhttps://openvapt.com\n",
		version.Version, version.Commit, runtime.GOOS, runtime.GOARCH, version.ChannelName(), terms.Tagline)
	if version.PreRelease() {
		fmt.Println("This is an unreleased build: it passed no release gate, may be incomplete or wrong and is used 100% at your own risk.")
	}
	if h, e := vulndb.EmbeddedHeader(); e == nil {
		fmt.Printf("Vulnerability data: snapshot %s (fixture: %t)\n", h.Generated, h.Fixture)
		for _, src := range h.Sources {
			fmt.Printf("  %s - %s - licence: %s\n", src.Name, src.URL, src.Licence)
		}
	}
}

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func usage(w io.Writer) {
	fmt.Fprint(w, `OpenVAPT - academic, non-commercial, read-only vulnerability self-assessment for this machine only.
Free for your own personal or business use, 100% at your own risk. Not for sale. Not for providing services.

New here? Start with these:
  openvapt demo                      Start here: scans a simulated server in memory, not this one
  openvapt scan --dry-run            Shows what a real scan would read, without reading it
  openvapt scan                      Assesses this machine (Linux; as root it can read protected files)
  openvapt plan <report folder>      Lists what to fix first

Usage:
`)
	for _, c := range commands {
		if c.Hidden {
			continue
		}
		syn := "openvapt " + strings.TrimSpace(c.Name+" "+c.Args)
		if len(syn) > 34 {
			fmt.Fprintf(w, "  %s\n  %-34s %s\n", syn, "", c.Summary)
			continue
		}
		fmt.Fprintf(w, "  %-34s %s\n", syn, c.Summary)
	}
	fmt.Fprint(w, `
Run "openvapt help <command>" for the flags and examples of one command, for example
"openvapt help scan" (--timeout bounds the whole scan, --fail-on sets the
severity that returns exit code 3, --suppress names a suppression file with a reason and an
expiry for each accepted finding). OpenVAPT is designed to send nothing off this machine.
"openvapt man" prints the manual page; "openvapt completion bash|zsh|fish" prints shell completion.

Exit Codes (checked in this order, so 0 means every selected check reached a verdict):
`)
	for _, e := range exitCodes {
		fmt.Fprintf(w, "  %d  %s\n", e.Code, e.Meaning)
	}
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

type scanFlags struct {
	out, formats, only, skip, baseline  string
	profile                             string
	suppress                            string
	failOn                              string
	dryRun, accept, noSign, quiet, demo bool
	open                                bool
	parallel                            int
	timeout                             time.Duration

	// Filled by prepare before any scanning starts.
	formatList []string
	old        *report.Report
	failAt     check.Severity // lowest severity that returns exit 3; "" never does
	sup        *report.Suppressions
}

// parseFailOn validates --fail-on: a severity name, or none.
func parseFailOn(s string) (check.Severity, error) {
	switch v := strings.ToLower(strings.TrimSpace(s)); v {
	case "":
		return check.High, nil // the default: Critical or High returns 3
	case "critical", "high", "medium", "low", "info":
		return check.Severity(v), nil
	case "none":
		return "", nil
	}
	return "", usageErr("--fail-on must be critical, high, medium, low, info or none (got %q)", s)
}

// exitCode maps a finished report to the documented exit code. Errors win
// over coverage gaps, which win over findings, so 0 is only ever returned
// when every selected check reached a verdict and nothing at or above
// failAt failed.
func exitCode(r *report.Report, failAt check.Severity) (int, string) {
	if r.Scan.Checks == 0 && len(r.Findings) == 0 {
		return 2, "no checks were run"
	}
	if r.Summary.Errors > 0 {
		return 5, "one or more checks ended with an internal error"
	}
	if r.Summary.Incomplete > 0 {
		return 4, "scan coverage was incomplete"
	}
	if failAt == "" {
		return 0, ""
	}
	n := 0
	for _, f := range r.Findings {
		if f.Status == string(check.Fail) && !f.FullySuppressed() && check.Severity(f.Severity).Rank() <= failAt.Rank() {
			n++
		}
	}
	if n > 0 {
		return 3, fmt.Sprintf("%d finding(s) at or above %s severity", n, failAt)
	}
	return 0, ""
}

// engineOptions turns the flags into engine options.
func (f *scanFlags) engineOptions() engine.Options {
	only := splitList(f.only)
	if p := findProfile(f.profile); p != nil {
		only = p.Only
	}
	return engine.Options{Only: only, Skip: splitList(f.skip), Parallel: f.parallel, Deadline: f.timeout, Inventory: slices.Contains(f.formatList, "cyclonedx")}
}

// parseFormats validates --format: trims, lower-cases and de-duplicates the
// list, and rejects unknown or empty values as a usage error (exit 2).
func parseFormats(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.Split(s, ",") {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" {
			continue
		}
		if !slices.Contains(report.Formats, f) {
			return nil, usageErr("unknown report format %q (use %s)", f, strings.Join(report.Formats, ", "))
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil, usageErr("--format needs at least one of %s", strings.Join(report.Formats, ", "))
	}
	return out, nil
}

// prepare validates flags and loads the baseline before scanning, so a typo
// fails in a second instead of after a full scan.
func (f *scanFlags) prepare() error {
	list, err := parseFormats(f.formats)
	if err != nil {
		return err
	}
	f.formatList = list
	failAt, err := parseFailOn(f.failOn)
	if err != nil {
		return err
	}
	f.failAt = failAt
	if f.parallel == 0 {
		f.parallel = 4
	}
	if f.parallel < 1 || f.parallel > engine.MaxParallel {
		return usageErr("--parallel must be between 1 and %d", engine.MaxParallel)
	}
	if f.timeout < 0 {
		return usageErr("--timeout must be a positive duration such as 30m")
	}
	if f.profile != "" {
		if findProfile(f.profile) == nil {
			return usageErr("unknown --profile %q (use %s)", f.profile, profileNames())
		}
		if f.only != "" {
			return usageErr("use --profile or --only, not both")
		}
	}
	opts := f.engineOptions()
	if bad := engine.Unmatched(opts.Only); len(bad) > 0 {
		return usageErr("--only names no known check id or prefix: %s", strings.Join(bad, ", "))
	}
	if bad := engine.Unmatched(opts.Skip); len(bad) > 0 {
		return usageErr("--skip names no known check id or prefix: %s", strings.Join(bad, ", "))
	}
	if len(engine.Select(opts)) == 0 {
		return usageErr("--only and --skip together select zero checks; nothing would be assessed")
	}
	if f.baseline != "" {
		old, err := report.Load(f.baseline)
		if err != nil {
			return usageErr("cannot use --baseline: %v", err)
		}
		f.old = old
	}
	if f.suppress != "" {
		sup, err := report.LoadSuppressions(f.suppress, time.Now().UTC())
		if err != nil {
			return usageErr("cannot use --suppress: %v", err)
		}
		f.sup = sup
		for _, e := range sup.Expired {
			fmt.Fprintf(os.Stderr, "warning: suppression for %s expired on %s and is ignored\n", e.ID, e.Expires)
		}
	}
	return nil
}

// defaultOutDir creates a fresh private report folder named after the time.
func defaultOutDir(prefix string) (string, error) {
	dir, err := os.MkdirTemp(".", prefix+time.Now().Format("20060102-150405")+"-")
	if err != nil {
		return "", err
	}
	// A private directory needs the execute bit; 0700 is owner-only.
	err = os.Chmod(dir, 0o700) // #nosec G302 -- directory, not a file
	if err != nil {
		return "", err
	}
	return dir, nil
}

func addScanFlags(fs *flag.FlagSet, f *scanFlags, defOut string) {
	fs.StringVar(&f.out, "out", defOut, "directory to write the report into (scan default: a new folder ~/openvapt-reports/<UTC time>, given back to the sudo user when sudo keeps HOME; demo default: a new folder in the current directory)")
	fs.BoolVar(&f.open, "open", false, "after writing, open report.html with /usr/bin/xdg-open, only in a desktop session (DISPLAY or WAYLAND_DISPLAY set) and never as root")
	fs.StringVar(&f.formats, "format", "html,json,sarif,md", "comma-separated report formats: html, json, sarif, md, csv (one row for each result), junit (for build systems) and cyclonedx (a list of the packages found, with their versions, as CycloneDX 1.6 JSON; share it with care)")
	fs.StringVar(&f.only, "only", "", "run only these check ids or prefixes (e.g. WEB-,HOST-SSH-001)")
	fs.StringVar(&f.skip, "skip", "", "skip these check ids or prefixes")
	fs.StringVar(&f.profile, "profile", "", "run one group of checks: "+profileNames())
	fs.StringVar(&f.baseline, "baseline", "", "previous report.json, or its folder, to compare against; what changed is printed and written into the new report")
	fs.BoolVar(&f.noSign, "no-sign", false, "do not sign the report")
	fs.BoolVar(&f.quiet, "quiet", false, "print less")
	fs.IntVar(&f.parallel, "parallel", 4, fmt.Sprintf("number of checks to run at once (1 to %d)", engine.MaxParallel))
	fs.DurationVar(&f.timeout, "timeout", 0, "bound the whole scan, for example 30m; checks still waiting when it passes are reported as errors (0 = no bound; each check always has its own 90s limit)")
	fs.StringVar(&f.failOn, "fail-on", "high", "lowest failed severity that returns exit code 3: critical, high, medium, low, info or none")
	fs.StringVar(&f.suppress, "suppress", "", "suppression file (JSON list with id, optional target, reason, expires); suppressed findings stay in the report and do not count toward --fail-on")
}

// scanFlagSet is the single definition of the scan flags, used by the
// command, the man page and shell completion.
func scanFlagSet(f *scanFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	addScanFlags(fs, f, "")
	fs.BoolVar(&f.dryRun, "dry-run", false, "print every fixed path, command and request the scan would use, and the patterns for those that depend on what the machine holds, then exit")
	fs.BoolVar(&f.accept, "accept-terms", false, "confirm you have read and accept every acknowledgement in 'openvapt terms' (for automation)")
	return fs
}

// demoFlagSet is the single definition of the demo flags.
func demoFlagSet(f *scanFlags, which, seed *string) *flag.FlagSet {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	fs.StringVar(which, "lab", "vulnerable", "which simulated server to scan: vulnerable, hardened or practice")
	fs.StringVar(seed, "seed", "", "practice lab seed, for example a student number (with --lab practice)")
	addScanFlags(fs, f, "")
	return fs
}

// A dry run reads nothing, so every file looks absent and every pattern
// matches nothing. The checks therefore reach only the operations that are
// fixed in the code. Operations behind a condition are declared by the check
// packages (PlanConditional) and printed with that condition. Operations a
// real scan derives from what it finds (the files a pattern matches, the
// sites a web server serves) cannot be listed one by one; dryRunPatterns
// names those families instead of pretending the list is complete.
// TestDryRunCoversLabOperations and TestDryRunNamesEveryPathInTheChecks hold
// the three parts to what the checks do.
const dryRunIntro = `Dry run: nothing will be read or executed.

A real scan performs three kinds of operation:
  1. Fixed ones, the same on every machine. Every one of them is listed first.
  2. Ones that run only when a condition holds (a file exists, a service
     listens, a package is installed). They are listed second, each with its
     condition in brackets.
  3. Ones that depend on what this machine holds. A dry run reads nothing, so
     it cannot list them one by one; their patterns are listed at the end.

Lines that start with glob are patterns; a real scan reads or stats what
they match. A star in any other line stands for a name found on this machine.

Fixed operations:
`

const dryRunConditional = `
Operations that run only when a condition holds:
`

// dryRunDocRootNames are the file and folder names, relative to a web
// document root or project folder, that the checks look for by name. The
// dry run prints them, and TestDryRunCoversLabOperations accepts an
// operation under such a folder only when it ends in one of them.
var dryRunDocRootNames = []string{
	".*", ".env", ".env.*", ".git", ".git/*", ".git/HEAD", ".hg/*", ".svn/*", "Cargo.lock", "Gemfile.lock", "Pipfile.lock",
	"administrator/manifests/files/joomla.xml", "app.py", "app/etc/env.php", "application-prod.properties",
	"application-prod.yml", "application.properties", "application.yaml", "application.yml", "bootstrap/cache",
	"compose.yaml", "compose.yml", "composer.lock", "config.production.json", "config/application.properties",
	"config/application.yml", "config/credentials/*.key", "config/environments/production.rb", "config/master.key",
	"config/secrets.yml", "configuration.php", "core/lib/Drupal.php", "docker-compose.yaml", "docker-compose.yml", "go.mod",
	"includes/bootstrap.inc", "jquery*.js", "main.py", "package-lock.json", "pnpm-lock.yaml", "poetry.lock", "requirements.txt", "run.py", "server.py", "settings.py",
	"settings/*.py", "sites/*/settings.php", "storage/framework", "storage/logs", "uv.lock", "var/cache", "var/log",
	"wp-config.php", "wp-includes/version.php", "wsgi.py", "yarn.lock",
}

// dryRunNameLines is dryRunDocRootNames wrapped for the dry run text.
var dryRunNameLines = func() string {
	var b strings.Builder
	line := "        "
	for i, n := range dryRunDocRootNames {
		if i < len(dryRunDocRootNames)-1 {
			n += ","
		}
		if len(line)+1+len(n) > 79 {
			b.WriteString(line + "\n")
			line = "        "
		}
		line += " " + n
	}
	return b.String() + line
}()

var dryRunPatterns = `
Operations that depend on this machine (not listed above, by pattern):
  read   every file matched by a glob pattern above (the dry run expands none)
  read   files under each web document root named in the local Apache, nginx or
         LiteSpeed configuration and under the folder above it, up to three
         folders deep, as under /srv, /opt, /var/www and /home/* in the glob
         lines above (never through a link). The names looked for there are:
` + dryRunNameLines + `
  walk   file metadata (never contents) under each web document root; there, and
         under /srv and /opt, the names of *.dist-info folders give the names and
         versions of installed Python packages
  read   files that the configuration read above points to: Include lines,
         drop-in folders, and EnvironmentFile= files of systemd units
  read   the drop-in folder of each systemd unit found, <unit>.d/*.conf, in
         /etc/systemd/system, /run/systemd/system, /usr/local/lib/systemd/system,
         /usr/lib/systemd/system and /lib/systemd/system
  stat   the program each systemd unit starts, and each folder named in a PATH
         setting of cron, /etc/environment or a login script (metadata only)
  stat   in the home folder of each account in /etc/passwd: the folder itself,
         .rhosts, .shosts, .netrc, .ssh and the private keys .ssh/id_*
         (metadata only); the authorized_keys file of root is read
  stat   also in those home folders, owner and permissions only, never the
         contents, and through no link that leads out of the folder:
         .aws/credentials, .azure/msal_token_cache.json,
         .config/gcloud/credentials.db, .kube/config, .docker/config.json,
         .git-credentials, .pgpass, .my.cnf, .npmrc, .pypirc, .bash_history,
         .zsh_history, .histfile, .ash_history, .sh_history, .history,
         .local/share/fish/fish_history, .mysql_history, .mariadb_history,
         .psql_history, .rediscli_history, .sqlite_history,
         .mongodb/mongosh/mongosh_repl_history, .dbshell, and no other file
  xattr  the file capabilities (security.capability, no other attribute) of the
         executable files found in the walks of /bin, /sbin, /usr/bin,
         /usr/sbin, /usr/libexec and /usr/lib; the files are not opened
  read   in each Tomcat installation found: RELEASE-NOTES, the context files
         under Catalina/localhost, and web.xml, context.xml and index.html of
         the manager, host-manager, docs and examples applications
  http   GET requests to 127.0.0.1 with the Host name of each site found in the
         local web server configuration, in place of <site> in the http lines
         above. Those lines are the whole list of paths; no other path is
         requested. Each request goes over http or https to the port that
         site's own listen or VirtualHost line names (80 or 443 when it names
         none). A site recognised as not answering on 127.0.0.1 is not
         requested; not every such site can be recognised.
         One HEAD request per site asks for /actuator/heapdump (status
         and headers only, no body), and one GET request per site for /
         carries the fixed header Origin: https://openvapt-cors-probe.invalid
  tls    handshakes with 127.0.0.1 on the local TLS ports, with each site name
         as SNI: TLS 1.2 and 1.3; TLS 1.0 and 1.1 offering every older cipher
         suite the Go library implements; TLS 1.2 with one weak suite at a
         time; and TLS 1.3 offering only the key exchange group X25519MLKEM768
  run    sshd -T -C user=<user>,host=localhost,addr=<address>, once for each user
         and address named in a Match block of sshd_config (nothing connects)
  run    systemctl is-active <unit> and systemctl is-enabled <unit> for unit
         names found on this machine and for a fixed list of legacy service,
         timer and crash dump units
  read   /lib/modules/<running kernel release>/modules.builtin, to learn whether
         nf_tables is built into the kernel, when /sys/module/nf_tables is absent

Every operation, listed or by pattern, is read-only. Requests go to 127.0.0.1
only. Note that 127.0.0.1 is whatever listens there: a local reverse proxy, an
SSH port forward or a NAT rule can pass a request on to another host.
`

// writeDryRun prints what a scan with these options would read, run and
// send, without doing any of it.
func writeDryRun(ctx context.Context, w io.Writer, opts engine.Options) {
	fmt.Fprint(w, dryRunIntro)
	rec := &sys.Recorder{W: w}
	engine.Run(ctx, rec, opts)
	fmt.Fprint(w, dryRunConditional)
	all.PlanConditional(rec)
	fmt.Fprint(w, dryRunPatterns)
}

func cmdScan(ctx context.Context, args []string) error {
	var f scanFlags
	fs := scanFlagSet(&f)
	_ = fs.Parse(args)
	if err := f.prepare(); err != nil {
		return err
	}

	opts := f.engineOptions()
	if f.dryRun {
		writeDryRun(ctx, os.Stdout, opts)
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("scan supports Linux only in this version; try 'openvapt demo' or 'openvapt scan --dry-run'")
	}
	if !f.accept && !confirmTerms(os.Stdin, os.Stdout) {
		return errors.New("terms not accepted; nothing was scanned")
	}
	if os.Geteuid() != 0 && !f.quiet {
		fmt.Println("Note: not running as root. Checks that need protected files will be Incomplete or Skipped.")
	}
	fmt.Printf("Scanning this machine with %d checks (read-only, local only)...\n", len(engine.Select(opts)))
	if left := len(check.All()) - len(engine.Select(opts)); f.profile != "" && left > 0 {
		fmt.Printf("Profile %s: the other %d checks do not run, so this report says nothing about them.\n", f.profile, left)
	}
	if os.Getenv("GOGC") == "" {
		// Most memory is the advisory list, which stays for the whole scan.
		// Collect earlier so a small server does not pay for it twice.
		debug.SetGCPercent(40)
	}
	r := engine.Run(ctx, sys.NewLive(), opts)
	return finish(r, f)
}

func cmdDemo(ctx context.Context, args []string) error {
	var f scanFlags
	var which, seedV string
	seed := &seedV
	fs := demoFlagSet(&f, &which, seed)
	// The help text invites  demo hardened ; accept one positional lab name
	// (before or after the flags) as a synonym for --lab and refuse anything
	// else, so a typo never scans the vulnerable lab in silence.
	var pos []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos, args = append(pos, args[0]), args[1:]
	}
	_ = fs.Parse(args)
	pos = append(pos, fs.Args()...)
	labFlag := false
	fs.Visit(func(fl *flag.Flag) { labFlag = labFlag || fl.Name == "lab" })
	switch len(pos) {
	case 0:
	case 1:
		if labFlag && which != pos[0] {
			return usageErr("lab given twice: --lab %s and %q", which, pos[0])
		}
		which = pos[0]
	default:
		return usageErr("demo takes at most one lab name (vulnerable, hardened or practice), got %q", strings.Join(pos, " "))
	}
	if err := f.prepare(); err != nil {
		return err
	}
	f.demo = true
	if which == "practice" {
		if strings.TrimSpace(*seed) == "" {
			return usageErr("--lab practice needs --seed, for example your student number")
		}
		if slices.Contains(f.formatList, "cyclonedx") {
			return usageErr("--format cyclonedx is not available for the practice lab")
		}
		fmt.Printf("Demo: scanning your practice lab server, seed %q (simulated in memory, your machine is not touched).\n", *seed)
		r := engine.Practice(ctx, *seed, f.engineOptions())
		return finish(r, f)
	}
	var s sys.System
	switch which {
	case "vulnerable":
		s = lab.Vulnerable()
	case "hardened":
		s = lab.Hardened()
	default:
		return usageErr("unknown lab %q (vulnerable, hardened or practice)", which)
	}
	fmt.Printf("Demo: scanning the simulated %q lab server (in memory, your machine is not touched).\n", which)
	r := engine.Run(ctx, s, f.engineOptions())
	r.Scan.Host = "lab-" + which + " (simulated)"
	if r.Inventory != nil {
		r.Inventory.Simulated = true
	}
	r.Scan.AsRoot = false // a simulated server says nothing about the operator
	return finish(r, f)
}

func finish(r *report.Report, f scanFlags) error {
	if f.formatList == nil {
		if err := f.prepare(); err != nil {
			return err
		}
	}
	r.ApplySuppressions(f.sup)
	r.Scan.Command = safeCommandLine(os.Args)
	if f.old != nil {
		r.Comparison = report.Compare(f.old, r) // before signing: it is part of the report
	}
	if !f.noSign {
		if path, err := sign.KeyPath(); err != nil {
			fmt.Fprintln(os.Stderr, "warning: report not signed:", err)
		} else if key, err := sign.LoadOrCreateKey(path); err != nil {
			fmt.Fprintln(os.Stderr, "warning: report not signed:", err)
		} else if err := sign.Sign(r, key); err != nil {
			fmt.Fprintln(os.Stderr, "warning: report not signed:", err)
		}
	}
	var rd *reportsDir
	if f.out == "" {
		var dir string
		var err error
		if f.demo {
			dir, err = defaultOutDir("openvapt-demo-report-")
		} else {
			home, _ := os.UserHomeDir()
			rd, err = scanReportsDir(home, time.Now(), sudoOwner(os.Geteuid(), os.Getenv, home))
			if rd != nil {
				dir = rd.Path
			}
		}
		if err != nil {
			return &exitError{code: 6, err: err}
		}
		f.out = dir
	}
	var files []string
	var err error
	if rd != nil {
		// The default folder was opened when it was created; write through
		// that handle, not through its path.
		files, err = rd.write(r, f.formatList)
	} else {
		files, err = r.WriteAll(f.out, f.formatList)
	}
	if rd != nil {
		if herr := rd.finish(files); err == nil && herr != nil {
			err = fmt.Errorf("could not give the report folder back to the sudo user: %w", herr)
		}
	}
	if err != nil {
		return &exitError{code: 6, err: err}
	}
	r.PrintSummary(os.Stdout)
	if r.Comparison != nil {
		fmt.Println()
		r.Comparison.Print(os.Stdout, true)
	}
	printReports(os.Stdout, files)
	if r.Inventory != nil {
		fmt.Println(report.InventoryNotice)
		for _, g := range r.Inventory.Gaps {
			fmt.Println("The CycloneDX list is incomplete:", g)
		}
	}
	if r.Integrity != nil && !f.quiet {
		fmt.Printf("report.json is signed with your local key (the files in other formats are not signed; check them against the verified JSON).\nKey fingerprint: %s\nAnyone can check it with: openvapt verify report.json --key-id %s\n", r.Integrity.KeyID, r.Integrity.KeyID)
	}
	if !f.quiet {
		printNextSteps(os.Stdout, files, r, f.demo, selfCommand())
	}
	if f.open {
		openReport(os.Stdout, files, os.Getenv, os.Geteuid())
	}
	if code, why := exitCode(r, f.failAt); code != 0 {
		return &exitError{code: code, err: errors.New(why)}
	}
	return nil
}

// confirmTerms asks the user to read and accept every acknowledgement by
// typing the exact phrase. Nothing about the answer is stored.
func confirmTerms(in io.Reader, out io.Writer) bool {
	fmt.Fprint(out, termsText())
	fmt.Fprintf(out, "\nIf you have read, studied, understood, acknowledged, agreed to and accepted all of the above,\ntype %s to continue (anything else cancels; nothing is stored): ", terms.AcceptPhrase)
	line, _ := bufio.NewReader(in).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), terms.AcceptPhrase)
}

type checksFlags struct {
	json             bool
	domain, severity string
}

func cmdChecks(args []string) error {
	var f checksFlags
	words := parseMixed(checksFlagSet(&f), args)
	switch strings.ToLower(f.domain) {
	case "", "host", "network", "web":
	default:
		return usageErr("--domain must be host, network or web (got %q)", f.domain)
	}
	switch strings.ToLower(f.severity) {
	case "", "critical", "high", "medium", "low", "info":
	default:
		return usageErr("--severity must be critical, high, medium, low or info (got %q)", f.severity)
	}
	list := []*check.Check{}
	for _, c := range findChecks(words) {
		if (f.domain == "" || strings.EqualFold(string(c.Domain), f.domain)) && (f.severity == "" || strings.EqualFold(string(c.Severity), f.severity)) {
			list = append(list, c)
		}
	}
	if f.json {
		b, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	if len(list) == 0 {
		return usageErr("no check matches. Try fewer words, or list them all: openvapt checks")
	}
	for _, c := range list {
		fmt.Printf("%-13s %-8s %-8s %s\n", c.ID, c.Domain, c.Severity, c.Title)
	}
	fmt.Printf("\n%d checks. Run 'openvapt explain <ID>' for details, or 'openvapt checks <words>' to search.\n", len(list))
	return nil
}

func checksFlagSet(f *checksFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("checks", flag.ExitOnError)
	fs.BoolVar(&f.json, "json", false, "print the matching checks as JSON")
	fs.StringVar(&f.domain, "domain", "", "only this domain: host, network or web")
	fs.StringVar(&f.severity, "severity", "", "only this severity: critical, high, medium, low or info")
	return fs
}

func cmdExplain(args []string) error {
	if len(args) == 0 {
		return usageErr("usage: openvapt explain <CHECK-ID>, for example openvapt explain HOST-SSH-001")
	}
	c := check.Get(args[0])
	if c == nil || len(args) > 1 {
		return unknownCheck(args)
	}
	fmt.Printf("%s  %s\nDomain: %s   Severity: %s   CVSS: %s\n\n", c.ID, c.Title, c.Domain, c.Severity, c.CVSS)
	fmt.Printf("What it checks:\n  %s\n\nWhy it matters:\n  %s\n\nHow it detects:\n  %s\n\nHow to fix:\n  %s\n\nHow to verify:\n  %s\n\n",
		c.Summary, c.Rationale, c.Detection, c.Fix, c.Verify)
	fmt.Println("References:")
	for _, r := range c.Refs {
		fmt.Printf("  - %s\n    %s\n", r.Title, r.URL)
	}
	if mods := academy.ForCheck(c.ID); len(mods) > 0 {
		fmt.Println("\nLearn more in the OpenVAPT Academy:")
		for _, m := range mods {
			fmt.Printf("  - %s: %s (%s, about %d minutes)\n    offline: openvapt learn %s\n    online:  https://openvapt.com/academy/%s.html\n", m.ID, m.Title, m.Level, m.Minutes, m.ID, strings.ToLower(m.ID))
		}
	}
	fmt.Printf("\nSource code: %s\nOnline: https://openvapt.com/checks/%s.html\n", c.SourceFile, c.ID)
	return nil
}

func cmdDiff(args []string) error {
	if len(args) != 2 {
		return usageErr("usage: openvapt diff <old.json> <new.json> (a report folder also works)")
	}
	old, err := report.Load(args[0])
	if err != nil {
		return usageErr("cannot read the older report: %v", err)
	}
	cur, err := report.Load(args[1])
	if err != nil {
		return usageErr("cannot read the newer report: %v", err)
	}
	report.PrintDiff(os.Stdout, old, cur)
	return nil
}

// verifyArgs accepts the report path before or after --key-id:
// "verify report.json --key-id X" and "verify --key-id X report.json".
func verifyArgs(args []string) (path, keyID string, err error) {
	var kV string
	k := &kV
	fs := verifyFlagSet(k)
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		path, args = args[0], args[1:]
	}
	if e := fs.Parse(args); e != nil {
		return "", "", usageErr("verify: %v", e)
	}
	if path == "" {
		path = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return "", "", usageErr("verify takes one report file, got %q and %q", path, fs.Arg(0))
	}
	if path == "" {
		return "", "", usageErr("usage: openvapt verify <report.json> [--key-id ID]")
	}
	return path, *k, nil
}

// shortKeyIDWarning returns the warning printed when --key-id was given as
// a legacy short key id, or "" for a full fingerprint or no id at all.
func shortKeyIDWarning(keyID string) string {
	if keyID == "" || !sign.IsShortKeyID(keyID) {
		return ""
	}
	return "warning: --key-id is a short key id and was matched as a prefix. A short id (16 characters is 64 bits) can be imitated by another key with enough effort. Ask the report owner for the full 64 character fingerprint and pass that."
}

func verifyFlagSet(k *string) *flag.FlagSet {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(k, "key-id", "", "expected signing key fingerprint, 64 hex characters (ask the report owner for it); an older 16 character key id is still accepted as a prefix, with a warning")
	return fs
}

func cmdVerify(args []string) error {
	path, keyID, err := verifyArgs(args)
	if err != nil {
		return err
	}
	r, err := sign.VerifyFile(path, keyID)
	if err != nil {
		return fmt.Errorf("NOT VERIFIED: %w", err)
	}
	if w := shortKeyIDWarning(keyID); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}
	fmt.Printf("Verified: this JSON file is unchanged since it was signed by key %s on %s.\n", r.Integrity.KeyID, r.Scan.Finished.Format("2006-01-02 15:04 UTC"))
	fmt.Println("Only report.json is signed. Files in other formats, such as HTML, Markdown, SARIF, CSV and JUnit, are views; compare them with this file. A CycloneDX file is a list of its own and is not signed either.")
	if keyID == "" {
		fmt.Println("Tip: pass --key-id to also confirm WHO signed it (the owner can tell you their key fingerprint).")
	}
	fmt.Println("A valid signature proves integrity only. It does not prove the machine is secure.")
	return nil
}

// keptValues are flags whose values are check ids, formats or numbers and
// are copied into the report's command line; every other value (paths,
// seeds) is replaced with a placeholder.
var keptValues = map[string]bool{"only": true, "profile": true, "skip": true, "format": true, "fail-on": true, "lab": true, "parallel": true, "timeout": true}

// safeCommandLine rebuilds the command line for the report without file
// paths, seeds or any free text.
func safeCommandLine(args []string) string {
	out := []string{"openvapt"}
	expectValue := ""
	for i, a := range args {
		if i == 0 {
			continue
		}
		if expectValue != "" {
			if keptValues[expectValue] {
				out = append(out, redact.String(a))
			} else {
				out = append(out, "<value>")
			}
			expectValue = ""
			continue
		}
		if !strings.HasPrefix(a, "-") {
			if i == 1 || a == "vulnerable" || a == "hardened" || a == "practice" {
				out = append(out, a)
			} else {
				out = append(out, "<value>")
			}
			continue
		}
		name := strings.TrimLeft(a, "-")
		if k, v, ok := strings.Cut(name, "="); ok {
			if keptValues[k] {
				out = append(out, "--"+k+"="+redact.String(v))
			} else {
				out = append(out, "--"+k+"=<value>")
			}
			continue
		}
		out = append(out, "--"+name)
		if fl := scanFlagSet(&scanFlags{}).Lookup(name); fl != nil {
			if bf, ok := fl.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
				expectValue = name
			}
		} else if name == "lab" || name == "seed" {
			expectValue = name
		}
	}
	return strings.Join(out, " ")
}
