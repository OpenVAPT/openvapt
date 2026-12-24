// Package engine runs checks and assembles the report.
//
// It follows the four phases of NIST SP 800-115 that apply to a
// non-intrusive self-assessment: planning (scope is fixed to this machine),
// discovery (collect), vulnerability analysis (checks), and reporting.
// The "attack" phase of 800-115 is deliberately absent: OpenVAPT never
// attempts exploitation.
package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/redact"
	"github.com/openvapt/openvapt/internal/report"
	"github.com/openvapt/openvapt/internal/sys"
	"github.com/openvapt/openvapt/internal/version"
)

// Options select which checks to run.
type Options struct {
	Only     []string      // run only these ids (or id prefixes such as "WEB-")
	Skip     []string      // skip these ids or prefixes
	Parallel int           // concurrent checks, default 4, at most MaxParallel
	Timeout  time.Duration // per check, default 90 s
	// Deadline bounds the whole scan (the --timeout flag). When it passes,
	// checks still waiting end with an Error result ("timed out") instead of
	// running, so the report is written and the exit code says what happened.
	Deadline time.Duration
	// Inventory also collects the packages found, for the CycloneDX format.
	Inventory bool
}

// MaxParallel caps --parallel so a typo cannot start hundreds of checks.
const MaxParallel = 32

func match(id string, list []string) bool {
	for _, p := range list {
		p = strings.ToUpper(strings.TrimSpace(p))
		if p != "" && (id == p || strings.HasPrefix(id, p)) {
			return true
		}
	}
	return false
}

// Unmatched returns the ids or prefixes in list that name no registered
// check, so a typo in --only or --skip is reported instead of ignored.
func Unmatched(list []string) []string {
	var bad []string
	all := check.All()
	for _, p := range list {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		found := false
		for _, c := range all {
			if match(c.ID, []string{p}) {
				found = true
				break
			}
		}
		if !found {
			bad = append(bad, p)
		}
	}
	return bad
}

// Select returns the checks chosen by Only/Skip.
func Select(o Options) []*check.Check {
	var out []*check.Check
	for _, c := range check.All() {
		if len(o.Only) > 0 && !match(c.ID, o.Only) {
			continue
		}
		if match(c.ID, o.Skip) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// Run executes the selected checks against s and returns a report.
func Run(ctx context.Context, s sys.System, o Options) *report.Report {
	if o.Parallel <= 0 {
		o.Parallel = 4
	}
	if o.Parallel > MaxParallel {
		o.Parallel = MaxParallel
	}
	if o.Timeout <= 0 {
		o.Timeout = 90 * time.Second
	}
	if o.Deadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.Deadline)
		defer cancel()
	}
	checks := Select(o)
	started := time.Now().UTC()
	ctr := collect.DetectContainer(ctx, s)

	findings := make([]report.Finding, len(checks))
	sem := make(chan struct{}, o.Parallel)
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func(i int, c *check.Check) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctr.Inside && collect.HostOnly(c.ID) {
				findings[i] = containerSkip(c, ctr)
				return
			}
			findings[i] = runOne(ctx, s, c, o.Timeout)
		}(i, c)
	}
	wg.Wait()

	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Status != b.Status {
			return statusRank(a.Status) < statusRank(b.Status)
		}
		if a.Severity != b.Severity {
			return check.Severity(a.Severity).Rank() < check.Severity(b.Severity).Rank()
		}
		return a.ID < b.ID
	})

	host, _ := os.Hostname()
	osr := collect.OSRelease(s)
	r := &report.Report{
		Schema: report.SchemaVersion,
		Tool:   report.Tool{Name: "OpenVAPT", Version: version.Version, Channel: string(version.Channel()), Commit: version.Commit, URL: "https://openvapt.com"},
		Scan: report.Scan{
			Started:  started,
			Finished: time.Now().UTC(),
			Host:     visible(host),
			OS:       visible(osr["PRETTY_NAME"]),
			AsRoot:   os.Geteuid() == 0,
			Checks:   len(checks),
			Sites:    slices.Clone(collect.VHosts(s)), // the original is shared
		},
		Findings:    findings,
		Methodology: report.Methodology,
		Limitations: limitations(ctr),
		Disclaimer:  report.Disclaimer,
	}
	for i, site := range r.Scan.Sites {
		r.Scan.Sites[i] = visible(site)
	}
	if o.Inventory {
		r.Inventory = inventory(ctx, s, osr, o.Timeout)
	}
	r.Scan.VulnDB = snapshotInfo(ctx, s, r.Scan.Finished)
	r.Citation = report.NewCitation(version.Version, started)
	r.Summarise()
	return r
}

// inventory lists the packages the vulnerability checks work with. Packages
// inside container images are not part of it.
func inventory(ctx context.Context, s sys.System, osr map[string]string, timeout time.Duration) *report.Inventory {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	before := cutSearches(s)
	inv := &report.Inventory{OS: osr["ID"], OSVersion: osr["VERSION_ID"]}
	add := func(items []collect.Installed) {
		for _, i := range items {
			// rpm lists the keys it trusts as packages of this name.
			if i.Package != "gpg-pubkey" {
				inv.Packages = append(inv.Packages, report.Package{Ecosystem: i.Ecosystem, Name: i.Package, Version: i.Version, Heuristic: i.Heuristic})
			}
		}
	}
	host, ok := collect.HostInventory(ctx, s)
	if add(host); !ok {
		inv.Gaps = append(inv.Gaps, "The operating system packages could not be read in full, or this distribution is not supported")
	}
	web, ok := collect.WebInventory(ctx, s)
	if add(web); !ok {
		inv.Gaps = append(inv.Gaps, "The libraries of web applications could not be read in full: a folder or lock file was unreadable, too large or in a form that is not understood")
	}
	if len(collect.WebGaps(s)) > 0 { // without its text, which names paths
		inv.Gaps = append(inv.Gaps, "Part of the web server configuration could not be read, so the libraries of a site may be missing")
	}
	if ctx.Err() != nil || cutSearches(s) > before {
		inv.Gaps = append(inv.Gaps, "The search for packages stopped at its limit")
	}
	return inv
}

// snapshotInfo records the vulnerability snapshot the CVE checks used.
func snapshotInfo(ctx context.Context, s sys.System, now time.Time) *report.VulnDB {
	db, err := collect.VulnDB(context.WithoutCancel(ctx), s)
	if err != nil {
		return nil
	}
	age := db.AgeDays(now)
	return &report.VulnDB{Generated: db.Header.Generated, Fixture: db.Header.Fixture, Advisories: db.Size(), AgeDays: age, Stale: age < 0 || age > report.StaleAfterDays}
}

func statusRank(s string) int {
	switch check.Status(s) {
	case check.Fail:
		return 0
	case check.Error:
		return 1
	case check.Incomplete:
		return 2
	case check.Pass:
		return 3
	default:
		return 3
	}
}

// abandonGrace is how long a timed-out check that ignores its context keeps
// its --parallel slot while the engine waits for it to return.
var abandonGrace = 15 * time.Second

// stopReason says why a running check was stopped. The scan's own context
// tells the three cases apart: it is cancelled by Ctrl-C, it passes its
// deadline when --timeout runs out, and it is untouched when only this
// check ran past its own limit.
func stopReason(parent context.Context, timeout time.Duration) string {
	switch {
	case errors.Is(parent.Err(), context.DeadlineExceeded):
		return "stopped: the scan time limit was reached while this check was running"
	case parent.Err() != nil:
		return "stopped: the scan was interrupted while this check was running"
	}
	return "timed out after " + timeout.String()
}

// runOne runs a single check with a timeout and turns a panic into an Error
// result, so one broken check can never stop the whole scan. The check runs
// in its own goroutine: a check that ignores its context (for example one
// stuck in a blocking read) is abandoned when the timeout fires, after a
// bounded wait (abandonGrace), instead of stalling the scan.
func runOne(parent context.Context, s sys.System, c *check.Check, timeout time.Duration) report.Finding {
	f := report.FromCheck(c)
	if parent.Err() != nil {
		f.Results = []check.Result{{Status: check.Error, Target: c.ID, Message: "not run: the scan deadline passed or the scan was interrupted before this check started"}}
		f.Status = string(check.Error)
		return f
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	type outcome struct {
		res      []check.Result
		panicked any
	}
	before := cutSearches(s)
	done := make(chan outcome, 1) // buffered: an abandoned check never blocks on send
	go func() {
		defer func() {
			if p := recover(); p != nil {
				if os.Getenv("OPENVAPT_DEBUG") != "" {
					fmt.Fprintln(os.Stderr, string(debug.Stack()))
				}
				done <- outcome{panicked: p}
			}
		}()
		done <- outcome{res: c.Run(ctx, s)}
	}()
	var res []check.Result
	select {
	case o := <-done:
		if o.panicked != nil {
			res = []check.Result{{Status: check.Error, Target: c.ID, Message: fmt.Sprintf("internal error: %v", o.panicked)}}
		} else if ctx.Err() != nil {
			res = []check.Result{{Status: check.Error, Target: c.ID, Message: stopReason(parent, timeout)}}
		} else {
			res = o.res
			if cutSearches(s) > before {
				// Checks run side by side, so this can also name a check whose
				// own search was complete. It never leaves one out.
				res = append(res[:len(res):len(res)], check.IncompleteR(c.ID, "A file search stopped at its limit while this check ran, so files may be missing from the result. A folder with a very large number of entries causes this"))
			}
		}
	case <-ctx.Done():
		res = []check.Result{{Status: check.Error, Target: c.ID, Message: stopReason(parent, timeout)}}
		// The caller holds a --parallel slot until this function returns.
		// Wait for the abandoned check to really stop before giving the slot
		// back, so checks that ignore their context cannot pile up beyond
		// --parallel. The wait is bounded: a check stuck for good is left
		// behind after abandonGrace and the scan goes on.
		grace := time.NewTimer(abandonGrace)
		select {
		case <-done:
		case <-grace.C:
			res[0].Message += "; the check did not stop within " + abandonGrace.String() + " and was left running"
		}
		grace.Stop()
	}
	for i := range res {
		res[i].Target = visible(redact.String(res[i].Target))
		res[i].Message = visible(redact.String(res[i].Message))
		res[i].Evidence = redact.All(res[i].Evidence)
		for j, e := range res[i].Evidence {
			res[i].Evidence[j] = visible(e)
		}
	}
	f.Results = res
	f.Status = string(overall(res))
	return f
}

// visible replaces control characters and invisible formatting characters, which
// a file name on the scanned machine can hold: in a terminal they could rewrite
// what is on the screen. Line ends and tabs stay.
func visible(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

// cutSearches counts the file searches that stopped at their limit so far, on
// a system that counts them.
func cutSearches(s sys.System) int64 {
	if c, ok := s.(interface{ CutSearches() int64 }); ok {
		return c.CutSearches()
	}
	return 0
}

// containerSkip records a host-only check as Skipped inside a container.
func containerSkip(c *check.Check, ctr collect.Container) report.Finding {
	f := report.FromCheck(c)
	f.Results = []check.Result{check.SkipR(c.ID, collect.ContainerSkipMessage(ctr))}
	f.Status = string(check.Skip)
	return f
}

// overall never lets a Pass hide incomplete coverage.
func overall(rs []check.Result) check.Status {
	has := map[check.Status]bool{}
	for _, r := range rs {
		has[r.Status] = true
	}
	for _, s := range []check.Status{check.Fail, check.Error, check.Incomplete, check.Pass} {
		if has[s] {
			return s
		}
	}
	return check.Skip
}

// limitations adds an unreleased build notice to the standard limitations when
// the report was produced by anything other than a Stable release.
func limitations(ctr collect.Container) []string {
	out := append([]string{}, report.Limitations...)
	if ctr.Inside {
		out = append(out, "This scan ran inside a container ("+ctr.Type+"; "+ctr.Evidence+"). Boot loader, Secure Boot, kernel module, non-namespaced kernel parameter, host mount, time synchronisation, host firewall and audit daemon checks were skipped because those settings belong to the host; scan the host itself to assess them.")
	}
	if version.PreRelease() {
		out = append(out, "This report was produced by a build of OpenVAPT that is not a Stable release ("+version.ChannelName()+", "+version.Version+"). It may be incomplete or wrong; confirm important findings by hand.")
	}
	return out
}
