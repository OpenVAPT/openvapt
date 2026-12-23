package report

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// MaxHistory caps how many reports one history reads, newest folders first.
const MaxHistory = 200

// historyRow is what one report says in a history.
type historyRow struct {
	Folder string
	Scan   Scan
	Tool   string
	Sum    Summary
	Checks string // the ids of the checks that ran
	DB     string // date of the vulnerability snapshot
}

// History is a list of reports in time order.
type History struct {
	Rows    []historyRow
	Skipped []string // folders whose report could not be read
	Older   int      // reports left out because of MaxHistory
}

// ReadHistory reads report.json in dir and in each folder directly inside it.
// Links are not followed: a report folder is a real folder.
func ReadHistory(dir string) (*History, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	folders := []string{dir}
	// ReadDir sorts by name, and the default names are UTC times.
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].IsDir() {
			folders = append(folders, filepath.Join(dir, entries[i].Name()))
		}
	}
	h := &History{}
	for _, d := range folders {
		p := filepath.Join(d, "report.json")
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if len(h.Rows) >= MaxHistory {
			h.Older++
			continue
		}
		r, err := Load(p)
		if err != nil {
			h.Skipped = append(h.Skipped, filepath.Base(d))
			continue
		}
		ids := make([]string, len(r.Findings))
		for i, f := range r.Findings {
			ids[i] = f.ID
		}
		sort.Strings(ids)
		row := historyRow{Folder: filepath.Base(d), Scan: r.Scan, Tool: r.Tool.Version, Sum: r.Summary, Checks: strings.Join(ids, " ")}
		if r.Scan.VulnDB != nil {
			row.DB = r.Scan.VulnDB.Generated
		}
		h.Rows = append(h.Rows, row)
	}
	if len(h.Rows) == 0 {
		return nil, fmt.Errorf("no report.json that can be read in %s or in the folders directly inside it", dir)
	}
	sort.SliceStable(h.Rows, func(i, j int) bool { return h.Rows[i].Scan.Started.Before(h.Rows[j].Scan.Started) })
	return h, nil
}

func (r historyRow) undecided() int {
	return r.Sum.Incomplete + r.Sum.Errors
}

// differs says why a row cannot be compared with the one before it, or "".
func (r historyRow) differs(p historyRow) string {
	switch {
	case r.Scan.Host != p.Scan.Host:
		return "another machine"
	case r.Scan.AsRoot != p.Scan.AsRoot:
		return "one scan ran as root, the other did not"
	case r.Tool != p.Tool:
		return "another OpenVAPT version"
	case r.Scan.Checks != p.Scan.Checks || r.Checks != p.Checks:
		return "another set of checks"
	case r.DB != p.DB:
		return "another vulnerability snapshot"
	}
	return ""
}

// Print writes the history as a table. The counts come from the reports as
// they are: a change of machine, version or checks is named, because a lower
// count then does not mean that something was fixed.
func (h *History) Print(w io.Writer) {
	fmt.Fprintf(w, "%-16s  %-20s %8s %5s %6s %4s %5s %7s %9s  %s\n", "Scan (UTC)", "Machine", "Critical", "High", "Medium", "Low", "Info", "Passed", "Undecided", "Compared With the Row Above")
	for i, r := range h.Rows {
		note := ""
		if i > 0 {
			p := h.Rows[i-1]
			if note = r.differs(p); note != "" {
				note = "not comparable: " + note
			} else if d := r.Sum.Failed - p.Sum.Failed; d != 0 {
				note = fmt.Sprintf("%+d failed", d)
			} else {
				note = "same number of failed checks"
			}
		}
		host := termText(r.Scan.Host)
		if rs := []rune(host); len(rs) > 20 {
			host = string(rs[:17]) + "..."
		}
		fmt.Fprintf(w, "%-16s  %-20s %8d %5d %6d %4d %5d %7d %9d  %s\n", r.Scan.Started.UTC().Format("2006-01-02 15:04"), host,
			r.Sum.Critical, r.Sum.High, r.Sum.Medium, r.Sum.Low, r.Sum.Info, r.Sum.Passed, r.undecided(), note)
	}
	if h.Older > 0 {
		fmt.Fprintf(w, "\n%s left out: only the newest %d are read.\n", plural(h.Older, "report", "reports"), MaxHistory)
	}
	for _, s := range h.Skipped {
		fmt.Fprintf(w, "Not read: %s\n", termText(s))
	}
	fmt.Fprintln(w, "\nFor what changed between two scans, run: openvapt diff <older folder> <newer folder>")
}

// WriteCSV writes one row for every report.
func (h *History) WriteCSV(w io.Writer) error {
	c := csv.NewWriter(w)
	c.UseCRLF = true
	rows := [][]string{{"started_utc", "host", "openvapt_version", "as_root", "checks", "critical", "high", "medium", "low", "info", "failed", "passed", "undecided", "skipped", "folder"}}
	for _, r := range h.Rows {
		n := strconv.Itoa
		rows = append(rows, []string{r.Scan.Started.UTC().Format("2006-01-02T15:04:05Z"), csvCell(r.Scan.Host), csvCell(r.Tool), strconv.FormatBool(r.Scan.AsRoot), n(r.Scan.Checks),
			n(r.Sum.Critical), n(r.Sum.High), n(r.Sum.Medium), n(r.Sum.Low), n(r.Sum.Info), n(r.Sum.Failed), n(r.Sum.Passed), n(r.undecided()), n(r.Sum.Skipped), csvCell(r.Folder)})
	}
	return c.WriteAll(rows)
}

// controlsNote keeps a table of controls from being read as an audit result.
const controlsNote = "These are the checks that OpenVAPT relates to each control. A control asks for more than a scan can see, so a row without failures does not mean that the control is met."

// PrintControls writes the results by control as a table.
func (r *Report) PrintControls(w io.Writer, keys ...string) {
	last := ""
	for _, c := range r.ControlCoverage(keys...) {
		if c.Framework != last {
			if last != "" {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "%s\n%-14s %7s %7s %7s %10s\n", c.Framework, "Control", "Checks", "Failed", "Passed", "No Verdict")
			last = c.Framework
		}
		fmt.Fprintf(w, "%-14s %7d %7d %7d %10d\n", termText(c.Control), c.Checks, c.Failed, c.Passed, c.Undecided())
	}
	fmt.Fprintf(w, "\n%s\n", controlsNote)
}

// WriteControlsCSV writes the results by control, one row for each.
func (r *Report) WriteControlsCSV(w io.Writer, keys ...string) error {
	c := csv.NewWriter(w)
	c.UseCRLF = true
	rows := [][]string{{"framework", "control", "checks", "failed", "passed", "no_verdict"}}
	for _, x := range r.ControlCoverage(keys...) {
		rows = append(rows, []string{x.Framework, csvCell(x.Control), strconv.Itoa(x.Checks), strconv.Itoa(x.Failed), strconv.Itoa(x.Passed), strconv.Itoa(x.Undecided())})
	}
	return c.WriteAll(rows)
}
