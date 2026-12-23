package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
)

// PlanOptions narrows the fix list.
type PlanOptions struct {
	Top      int            // how many steps to print, 0 for all
	Severity check.Severity // lowest severity to include, "" for all
	Effort   check.Effort   // only this effort, "" for all
	Markdown bool           // a checklist for a ticket or a wiki page
}

// planTargets is how many places a step names before it says "and N more".
const planTargets = 3

// Plan returns the steps to take, most useful first, and how many failed
// checks were left out because every result is an accepted suppression.
func (r *Report) Plan(o PlanOptions) (steps []Finding, accepted int) {
	for _, f := range r.RemediationPlan() {
		if o.Severity != "" && check.Severity(f.Severity).Rank() > o.Severity.Rank() {
			continue
		}
		if o.Effort != "" && f.Effort != o.Effort {
			continue
		}
		if f.FullySuppressed() {
			accepted++
			continue
		}
		steps = append(steps, f)
	}
	return steps, accepted
}

// Fixes is the whole fix list in order, without accepted findings.
func (r *Report) Fixes() []Finding {
	steps, _ := r.Plan(PlanOptions{})
	return steps
}

// failedTargets names the places one step applies to, suppressed ones left out.
func failedTargets(f Finding) (names []string, more int) {
	seen := map[string]bool{}
	for _, res := range f.Results {
		t := termText(res.Target)
		if res.Status != check.Fail || t == "" || seen[t] || f.SuppressionFor(res) != nil {
			continue
		}
		seen[t] = true
		if len(names) == planTargets {
			more++
			continue
		}
		names = append(names, t)
	}
	return names, more
}

// PrintPlan writes the steps as plain text or as a Markdown checklist. The
// report may come from a file, so every value from it is cleaned first.
func (r *Report) PrintPlan(w io.Writer, o PlanOptions) {
	steps, accepted := r.Plan(o)
	total := len(steps)
	if o.Top > 0 && len(steps) > o.Top {
		steps = steps[:o.Top]
	}
	when := r.Scan.Started.UTC().Format("2006-01-02 15:04 UTC")
	host := termText(r.Scan.Host)
	if o.Markdown {
		fmt.Fprintf(w, "# Fix Plan for %s\n\nFrom the OpenVAPT report of %s. Showing %d of %d.\n\n", mdText(host), when, len(steps), total)
	} else {
		fmt.Fprintf(w, "Fix plan for %s, from the report of %s\nShowing %d of %d, most useful first. OpenVAPT changes nothing; you make each change yourself.\n", host, when, len(steps), total)
	}
	if total == 0 {
		fmt.Fprintln(w, "\nNo failed check matches. This does not prove the machine is free of weaknesses.")
	}
	for i, f := range steps {
		names, more := failedTargets(f)
		where := strings.Join(names, "; ")
		if more > 0 {
			where += fmt.Sprintf("; and %d more", more)
		}
		if o.Markdown {
			fmt.Fprintf(w, "- [ ] **%s: %s** (%s severity, %s effort)\n", mdText(f.ID), mdText(f.Title), mdText(f.Severity), mdText(string(f.Effort)))
			if where != "" {
				fmt.Fprintf(w, "  - Where: %s\n", mdText(where))
			}
			fmt.Fprintf(w, "  - Fix: %s\n  - Check it worked: %s\n", mdText(f.Fix), mdCode(f.Verify))
			continue
		}
		fmt.Fprintf(w, "\n%d. %s  %s  (%s, %s effort)\n", i+1, strings.ToUpper(termText(f.Severity)), termText(f.Title), termText(f.ID), termText(string(f.Effort)))
		if where != "" {
			fmt.Fprintln(w, indent("Where:  ", where))
		}
		fmt.Fprintln(w, indent("Fix:    ", termText(f.Fix)))
		fmt.Fprintln(w, indent("Verify: ", termText(f.Verify)))
	}
	if n := total - len(steps); n > 0 {
		fmt.Fprintf(w, "\n%d more not shown. Use --top 0 to list every one.\n", n)
	}
	if accepted > 0 {
		fmt.Fprintf(w, "\n%s left out because the suppression file accepts every result.\n", plural(accepted, "failed check", "failed checks"))
	}
	if gaps := r.Summary.Incomplete + r.Summary.Errors + r.Summary.Skipped; gaps > 0 {
		fmt.Fprintf(w, "\n%s could not decide, so this list may be missing something. See Coverage Gaps in the report.\n", plural(gaps, "check", "checks"))
	}
	if n := r.Summary.IncompleteTargets; n > 0 {
		fmt.Fprintf(w, "\n%s could not be read inside checks that did reach a verdict.\n", plural(n, "place", "places"))
	}
	if total > 0 {
		fmt.Fprintln(w, "\nOpenVAPT changes nothing; you make each change yourself, at your own risk.\nKeep a copy of each file, change one thing at a time, and keep a second\nsession open when you touch SSH or the firewall.")
	}
}

// indent word-wraps s to 88 columns behind a label.
func indent(label, s string) string {
	const width = 88
	pad := "   " + strings.Repeat(" ", len(label))
	line, empty := "   "+label, true
	var b strings.Builder
	for _, word := range strings.Fields(s) {
		if !empty && len(line)+1+len(word) > width {
			b.WriteString(line + "\n")
			line, empty = pad, true
		}
		if !empty {
			line += " "
		}
		line += word
		empty = false
	}
	b.WriteString(line)
	return b.String()
}
