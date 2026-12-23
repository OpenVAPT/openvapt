package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/report"
)

type planFlags struct {
	top                      int
	severity, effort, format string
}

func planFlagSet(f *planFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("plan", flag.ExitOnError)
	fs.IntVar(&f.top, "top", 10, "how many steps to show (0 = all)")
	fs.StringVar(&f.severity, "severity", "", "lowest severity to include: critical, high, medium, low or info (all when not set)")
	fs.StringVar(&f.effort, "effort", "", "only fixes of this effort: low, medium or high (all when not set)")
	fs.StringVar(&f.format, "format", "text", "text, or md for a Markdown checklist")
	return fs
}

// cmdPlan prints what to fix first from a report that already exists. It
// reads that one report and nothing else, and changes nothing.
func cmdPlan(args []string) error {
	var f planFlags
	pos := parseMixed(planFlagSet(&f), args)
	if len(pos) != 1 {
		return usageErr("usage: openvapt plan <report.json or its folder> [--top N] [--severity S] [--effort E] [--format md]")
	}
	o := report.PlanOptions{Top: f.top}
	if f.top < 0 {
		return usageErr("--top must be 0 or more")
	}
	switch s := strings.ToLower(f.severity); s {
	case "", "critical", "high", "medium", "low", "info":
		o.Severity = check.Severity(s)
	default:
		return usageErr("--severity must be critical, high, medium, low or info (got %q)", f.severity)
	}
	switch e := check.Effort(strings.ToLower(f.effort)); e {
	case "", check.EffortLow, check.EffortMedium, check.EffortHigh:
		o.Effort = e
	default:
		return usageErr("--effort must be low, medium or high (got %q)", f.effort)
	}
	switch strings.ToLower(f.format) {
	case "text":
	case "md":
		o.Markdown = true
	default:
		return usageErr("--format must be text or md (got %q)", f.format)
	}
	r, err := report.Load(pos[0])
	if err != nil {
		return usageErr("cannot read the report: %v", err)
	}
	r.PrintPlan(os.Stdout, o)
	return nil
}

// printNextSteps says what to do with the report that was just written.
func printNextSteps(w io.Writer, files []string, r *report.Report, demo bool) {
	if r.Summary.Failed == 0 {
		return
	}
	for _, p := range files {
		if filepath.Base(p) != "report.json" {
			continue
		}
		dir := shellQuote(filepath.Dir(p))
		plan, again := "openvapt plan", "openvapt scan"
		if demo {
			again = "openvapt demo hardened"
		}
		if os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" {
			// Under sudo the report is usually in root's home, and the next
			// scan compares only when it runs the same way.
			plan, again = "sudo "+plan, "sudo "+again
		}
		fixes := r.Fixes()
		if len(fixes) == 0 {
			return // every failure is accepted in the suppression file
		}
		fmt.Fprintf(w, "\nNext Steps:\n  1. See what to fix first:      %s %s\n  2. Read about one finding:     openvapt explain %s\n  3. After fixing, scan again:   %s --baseline %s\n", plan, dir, fixes[0].ID, again, dir)
	}
}

// shellQuote quotes a path for a POSIX shell when it needs it.
func shellQuote(s string) string {
	if s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+", r))
	}) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
