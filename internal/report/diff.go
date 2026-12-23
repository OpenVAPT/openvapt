package report

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/redact"
)

// Change is the difference for one check between two reports.
type Change struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Before   string `json:"before,omitempty"` // status in the older report, empty when it was not run
	After    string `json:"after,omitempty"`  // status in the newer report, empty when it was not run
	Note     string `json:"note,omitempty"`
}

// Comparison is what changed between an older report (the baseline) and a
// newer one. Only a check that failed before and now passes, with no place
// skipped or unreadable that was judged before, counts as Fixed. A check that could not decide this
// time, or was not run, is never presented as an improvement.
type Comparison struct {
	Baseline    string   `json:"baseline"`              // scan time of the older report, UTC
	Current     string   `json:"current"`               // scan time of the newer report, UTC
	Notes       []string `json:"notes,omitempty"`       // differences that affect how to read the lists
	Fixed       []Change `json:"fixed,omitempty"`       // failed, now passes
	New         []Change `json:"new,omitempty"`         // did not fail before, fails now
	Added       []Change `json:"added,omitempty"`       // fails now, was not part of the older report
	Unconfirmed []Change `json:"unconfirmed,omitempty"` // failed, now could not be decided
	NotRun      []Change `json:"not_run,omitempty"`     // failed, not part of the newer report
	Open        []Change `json:"open,omitempty"`        // failed, still fails
}

// ChangeGroup is one titled list of a comparison, for display.
type ChangeGroup struct {
	Title, Meaning string
	Changes        []Change
}

// Groups lists every part of the comparison in reading order.
func (c *Comparison) Groups() []ChangeGroup {
	return []ChangeGroup{
		{"Fixed", "Failed before and passes now, if both reports come from the same machine.", c.Fixed},
		{"New", "Did not fail before and fails now.", c.New},
		{"New Checks", "Fails now. The older report did not include this check, so the weakness may not be new.", c.Added},
		{"Not Confirmed", "Failed before. This time the check could not decide, so do not treat it as fixed.", c.Unconfirmed},
		{"Not Checked", "Failed before. The newer report did not include this check.", c.NotRun},
		{"Still Open", "Failed before and still fails.", c.Open},
	}
}

// targets returns the places of f with one of the given statuses, in order
// and without repeats. No status means every place.
func targets(f Finding, st ...check.Status) []string {
	var out []string
	for _, r := range f.Results {
		if t := termText(r.Target); t != "" && !slices.Contains(out, t) && (len(st) == 0 || slices.Contains(st, r.Status)) {
			out = append(out, t)
		}
	}
	return out
}

// without returns the entries of a that are not in b.
func without(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// few names up to three places.
func few(names []string) string {
	if len(names) > planTargets {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:planTargets], ", "), len(names)-planTargets)
	}
	return strings.Join(names, ", ")
}

// unjudged says why a check that failed in p and passes in f is not proof of
// a fix, or "" when it is. A Pass can stand beside places that were skipped
// or could not be read, and a site that failed may not have been scanned.
func unjudged(old, cur *Report, p, f Finding) string {
	if otherMachine(old, cur) {
		return "passes, but on a different machine"
	}
	if len(f.Results) == 0 {
		return "passes, but the report does not say what was looked at"
	}
	if incompleteTargets(f) > 0 {
		return "passes, but part of its input could not be read"
	}
	for _, r := range f.Results {
		if r.Status == check.Fail || r.Status == check.Skip && termText(r.Target) == "" {
			return "passes, but one of its results does not"
		}
	}
	missing := without(targets(p, check.Fail), targets(f))
	// A place that was only ever skipped says nothing about the fix. Neither
	// does a skipped place that is new, when every failed place was judged.
	onlySkipped := without(targets(p, check.Skip), targets(p, check.Fail, check.Pass))
	skipped := without(targets(f, check.Skip), onlySkipped)
	if len(missing) == 0 {
		skipped = without(skipped, without(skipped, targets(p)))
	}
	if len(skipped) > 0 {
		return "skipped this time: " + few(skipped)
	}
	var gone []string
	for _, t := range missing {
		for _, site := range old.Scan.Sites {
			if onSite(t, site) && !slices.Contains(cur.Scan.Sites, site) {
				gone = append(gone, t)
				break
			}
		}
	}
	if len(gone) > 0 {
		return "site not scanned this time: " + few(gone)
	}
	if len(missing) > 0 && old.Scan.AsRoot && !cur.Scan.AsRoot {
		return "not listed by this scan, which did not run as root: " + few(missing)
	}
	return ""
}

// otherMachine reports whether the two reports are about different machines,
// where a pass proves nothing about the older failure. The simulated labs are
// made to be compared with each other.
func otherMachine(old, cur *Report) bool {
	const lab = " (simulated)"
	return old.Scan.Host != cur.Scan.Host && !(strings.HasSuffix(old.Scan.Host, lab) && strings.HasSuffix(cur.Scan.Host, lab))
}

// onSite reports whether a place belongs to a website: checks write it as
// a.com, a.com:8443, a.com/path or "a.com on port 443".
func onSite(place, site string) bool {
	rest, ok := strings.CutPrefix(place, site)
	return ok && (rest == "" || rest[0] == '/' || rest[0] == ':' || strings.HasPrefix(rest, " on port "))
}

// noLongerListed names places that failed before and are absent now, such as
// a closed port, when the check lists its places one by one.
func noLongerListed(p, f Finding) string {
	now := targets(f)
	if len(without(now, targets(p))) == len(now) {
		// The two scans name nothing in common, so absence means nothing, but
		// the reader should know that the pass was given for another place.
		if was := without(targets(p, check.Fail), now); len(was) > 0 && len(now) > 0 {
			return "failed before in " + few(was) + ", passes now in " + few(now)
		}
		return ""
	}
	if gone := without(targets(p, check.Fail), now); len(gone) > 0 {
		return "no longer listed: " + few(gone)
	}
	return ""
}

// advisories lists the advisories that f fails for, in order, including those
// that a result only sums up.
func advisories(f Finding) []string {
	var out []string
	seen := map[string]bool{"": true}
	for _, r := range f.Results {
		if r.Status != check.Fail {
			continue
		}
		for _, a := range append([]string{r.Advisory()}, r.Further...) {
			if a = termText(a); !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// openNote says what changed inside a check that still fails.
func openNote(p, f Finding) string {
	var notes []string
	was, is := targets(p, check.Fail), targets(f, check.Fail)
	if x := without(is, was); len(x) > 0 {
		notes = append(notes, "new place: "+few(x))
	}
	if x := without(was, is); len(x) > 0 {
		notes = append(notes, "no longer failing: "+few(x))
	}
	// A report from before v0.3.0 names no advisories, so there is nothing to compare.
	if old, cur := advisories(p), advisories(f); len(old) > 0 && len(cur) > 0 {
		if x := without(cur, old); len(x) > 0 {
			notes = append(notes, "new advisory: "+few(x))
		}
		if x := without(old, cur); len(x) > 0 {
			notes = append(notes, "advisory gone: "+few(x))
		}
	}
	if p.Severity != f.Severity {
		notes = append(notes, "severity was "+termText(p.Severity))
	}
	if f.FullySuppressed() && !p.FullySuppressed() {
		notes = append(notes, "accepted in the suppression file")
	}
	return strings.Join(notes, "; ")
}

// Compare works out what changed from old to cur.
func Compare(old, cur *Report) *Comparison {
	const stamp = "2006-01-02 15:04"
	c := &Comparison{Baseline: old.Scan.Started.UTC().Format(stamp), Current: cur.Scan.Started.UTC().Format(stamp)}
	if old.Scan.Started.After(cur.Scan.Started) {
		c.Notes = append(c.Notes, "The first report is newer than the second. Give the older report first, or the lists read backwards.")
	}
	if old.Scan.Host != cur.Scan.Host {
		c.Notes = append(c.Notes, "The two reports name different machines, so a difference may not be a change.")
	}
	if old.Scan.AsRoot != cur.Scan.AsRoot {
		c.Notes = append(c.Notes, "Only one of the two scans ran as root. A scan without root cannot read some protected files.")
	}
	if old.Tool.Version != cur.Tool.Version {
		c.Notes = append(c.Notes, "The reports come from different OpenVAPT versions ("+termText(old.Tool.Version)+" and "+termText(cur.Tool.Version)+"), so some checks may judge differently.")
	}
	if a, b := old.Scan.VulnDB, cur.Scan.VulnDB; a != nil && b != nil && a.Generated != b.Generated {
		c.Notes = append(c.Notes, "The vulnerability snapshots differ, so known-vulnerability results can change without any change on the machine.")
	}

	const fail = string(check.Fail)
	prev := map[string]Finding{}
	for _, f := range old.Findings {
		prev[f.ID] = f
	}
	seen := map[string]bool{}
	for _, f := range cur.Findings {
		seen[f.ID] = true
		p, had := prev[f.ID]
		ch := Change{ID: f.ID, Title: f.Title, Severity: f.Severity, Before: p.Status, After: f.Status}
		switch {
		case f.Status == fail && !had:
			c.Added = append(c.Added, ch)
		case f.Status == fail && p.Status == fail:
			ch.Note = openNote(p, f)
			c.Open = append(c.Open, ch)
		case f.Status == fail:
			if p.Status != string(check.Pass) {
				ch.Note = "was " + termText(p.Status) + " before, so it may not be new"
			}
			c.New = append(c.New, ch)
		case p.Status != fail:
			// It did not fail before and does not fail now.
		case f.Status == string(check.Pass):
			if ch.Note = unjudged(old, cur, p, f); ch.Note != "" {
				c.Unconfirmed = append(c.Unconfirmed, ch)
				break
			}
			ch.Note = noLongerListed(p, f)
			c.Fixed = append(c.Fixed, ch)
		default:
			ch.Note = "now " + termText(f.Status)
			c.Unconfirmed = append(c.Unconfirmed, ch)
		}
	}
	for _, p := range old.Findings {
		if p.Status == fail && !seen[p.ID] {
			c.NotRun = append(c.NotRun, Change{ID: p.ID, Title: p.Title, Severity: p.Severity, Before: p.Status})
		}
	}
	// Both reports can come from a file, so nothing they say about a place is
	// copied into a new report without the redaction every result gets.
	c.Notes = redact.All(c.Notes)
	for _, g := range c.Groups() {
		cs := g.Changes
		for i := range cs {
			for _, f := range []*string{&cs[i].ID, &cs[i].Title, &cs[i].Severity, &cs[i].Before, &cs[i].After, &cs[i].Note} {
				*f = redact.String(*f)
			}
		}
		sort.SliceStable(cs, func(i, j int) bool {
			a, b := check.Severity(cs[i].Severity).Rank(), check.Severity(cs[j].Severity).Rank()
			if a != b {
				return a < b
			}
			return cs[i].ID < cs[j].ID
		})
	}
	return c
}

// Print writes the comparison for a terminal. With brief, a long list shows
// its Critical and High checks and counts the rest; New is always complete.
func (c *Comparison) Print(w io.Writer, brief bool) {
	fmt.Fprintf(w, "Comparing %s -> %s (UTC)\n", c.Baseline, c.Current)
	for _, n := range c.Notes {
		fmt.Fprintf(w, "Note: %s\n", n)
	}
	fmt.Fprintln(w)
	for _, g := range c.Groups() {
		always := g.Title == "Fixed" || g.Title == "New" || g.Title == "Still Open"
		if len(g.Changes) == 0 && !always {
			continue
		}
		fmt.Fprintf(w, "%s (%d)  %s\n", g.Title, len(g.Changes), g.Meaning)
		hidden := 0
		for _, x := range g.Changes {
			if brief && len(g.Changes) > maxListed && g.Title != "New" && check.Severity(x.Severity).Rank() > check.High.Rank() {
				hidden++
				continue
			}
			note := ""
			if x.Note != "" {
				note = " (" + termText(x.Note) + ")"
			}
			fmt.Fprintf(w, "  %-9s %-13s %s%s\n", strings.ToUpper(termText(x.Severity)), termText(x.ID), termText(x.Title), note)
		}
		if hidden > 0 {
			fmt.Fprintf(w, "  ... and %d Medium, Low or Info. The report lists every one.\n", hidden)
		}
		fmt.Fprintln(w)
	}
}

// PrintDiff writes a human-readable comparison of two reports.
func PrintDiff(w io.Writer, old, cur *Report) { Compare(old, cur).Print(w, false) }

// termText makes text that came from a file safe for one terminal line:
// control and invisible formatting characters (escape sequences, line
// breaks, direction overrides) become spaces.
func termText(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s))
}
