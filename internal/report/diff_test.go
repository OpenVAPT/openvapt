package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
)

func one(id string, st ...check.Status) Finding {
	f := Finding{ID: id, Title: "Title " + id, Severity: "high", Status: string(st[0]), Fix: "Fix it", Verify: "check", Effort: check.EffortLow}
	for _, s := range st {
		f.Results = append(f.Results, check.Result{Status: s, Target: "t" + id, Message: "m"})
	}
	return f
}

func ids(cs []Change) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.ID)
	}
	return strings.Join(out, ",")
}

// Only fail to a complete pass is Fixed. A skipped, incomplete, errored,
// partly read or missing check was once reported as fixed or dropped.
func TestCompareNeverCallsAnUndecidedCheckFixed(t *testing.T) {
	old := &Report{Findings: []Finding{one("A", check.Fail), one("B", check.Fail), one("C", check.Fail), one("D", check.Fail), one("E", check.Fail),
		one("F", check.Fail), one("G", check.Fail, check.Fail), one("H", check.Pass), one("I", check.Skip), one("J", check.Pass)}}
	cur := &Report{Findings: []Finding{one("A", check.Pass), one("B", check.Skip), one("C", check.Incomplete), one("D", check.Error), one("E", check.Pass, check.Incomplete),
		one("G", check.Fail), one("H", check.Fail), one("I", check.Fail), one("J", check.Pass), one("K", check.Fail)}}
	c := Compare(old, cur)
	for _, x := range []struct{ name, got, want string }{
		{"fixed", ids(c.Fixed), "A"}, {"unconfirmed", ids(c.Unconfirmed), "B,C,D,E"}, {"not run", ids(c.NotRun), "F"},
		{"open", ids(c.Open), "G"}, {"new", ids(c.New), "H,I"}, {"added", ids(c.Added), "K"},
	} {
		if x.got != x.want {
			t.Errorf("%s: got %s, want %s", x.name, x.got, x.want)
		}
	}
	cur.Comparison = c
	h, err := cur.HTML()
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"html": string(h), "md": cur.Markdown()} {
		for _, want := range []string{"Changes Since the Baseline", "Not Confirmed (4)", "Not Checked (1)", "New Checks (1)"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
}

// Every text field of a change comes from a file, the check id included.
func TestCompareRedactsEveryField(t *testing.T) {
	const secret = "AKIAIOSFODNN7EXAMPLE"
	f := one(secret, check.Fail)
	f.Severity, f.Status = "high "+secret, "fail"
	c := Compare(&Report{Findings: []Finding{f}}, &Report{})
	if len(c.NotRun) != 1 || strings.Contains(fmt.Sprintf("%+v", c), secret) {
		t.Errorf("the secret reached the comparison: %+v", c)
	}
}

// A pass on another machine is no fix, and a secret in an old or edited
// report must not reach the new one through the comparison.
func TestCompareOtherMachineAndRedaction(t *testing.T) {
	old, cur := &Report{Findings: []Finding{one("A", check.Fail)}}, &Report{Findings: []Finding{one("A", check.Pass)}}
	old.Scan.Host, cur.Scan.Host = "web1", "web2"
	if c := Compare(old, cur); len(c.Fixed) != 0 || ids(c.Unconfirmed) != "A" {
		t.Errorf("a pass on another machine was reported as fixed: %+v", c)
	}
	old.Scan.Host, cur.Scan.Host = "lab-vulnerable (simulated)", "lab-hardened (simulated)"
	if c := Compare(old, cur); ids(c.Fixed) != "A" {
		t.Errorf("the labs must stay comparable: %+v", c)
	}
	cur.Scan.Host = old.Scan.Host
	old.Findings[0].Title = "password=hunter2secret"
	old.Findings[0].Results[0].Target = "mysql --password=hunter2secret"
	cur.Findings[0] = one("A", check.Fail)
	cur.Findings = append(cur.Findings, one("B", check.Pass))
	old.Findings = append(old.Findings, old.Findings[0])
	old.Findings[1].ID = "GONE"
	c := Compare(old, cur)
	if len(c.Open) != 1 || len(c.NotRun) != 1 {
		t.Fatalf("unexpected comparison: %+v", c)
	}
	var b bytes.Buffer
	c.Print(&b, false)
	cur.Comparison = c
	if text := b.String() + cur.Markdown(); strings.Contains(text, "hunter2secret") {
		t.Errorf("a secret from the older report was copied:\n%s", text)
	}
}

// A Pass in one place must not hide a place that failed before and was not
// judged this time.
func TestComparePlaces(t *testing.T) {
	web := func(sev string, rs ...check.Result) Finding {
		return Finding{ID: "W", Title: "W", Severity: sev, Status: string(rs[0].Status), Results: rs}
	}
	res := func(s check.Status, target string) check.Result { return check.Result{Status: s, Target: target} }
	rep := func(f Finding, sites ...string) *Report {
		r := &Report{Findings: []Finding{f}}
		r.Scan.Sites = sites
		return r
	}
	const P, F, S = check.Pass, check.Fail, check.Skip
	old := rep(web("medium", res(F, "a.com"), res(P, "b.com")), "a.com", "b.com")
	root := rep(web("medium", res(F, "a.com"), res(P, "b.com")), "a.com", "b.com")
	root.Scan.AsRoot = true
	empty := web("medium", res(P, "x"))
	empty.Results = nil
	accepted := web("critical", res(F, "a.com"))
	accepted.Suppressed = []Suppressed{{Target: "a.com"}}
	for _, x := range []struct {
		name        string
		old, cur    *Report
		group, note string
	}{
		{"both pass", old, rep(web("medium", res(P, "a.com"), res(P, "b.com")), "a.com", "b.com"), "Fixed", ""},
		{"skipped now", old, rep(web("medium", res(P, "b.com"), res(S, "a.com")), "a.com", "b.com"), "Not Confirmed", "skipped this time: a.com"},
		{"site gone", old, rep(web("medium", res(P, "b.com")), "b.com"), "Not Confirmed", "site not scanned this time: a.com"},
		{"site on a port gone", rep(web("medium", res(F, "a.com:8443"), res(P, "b.com")), "a.com", "b.com"), rep(web("medium", res(P, "b.com")), "b.com"), "Not Confirmed", "site not scanned this time: a.com:8443"},
		{"failed and skipped before", rep(web("medium", res(F, "a.com"), res(S, "a.com"))), rep(web("medium", res(P, "b.com"), res(S, "a.com"))), "Not Confirmed", "skipped this time: a.com"},
		{"fail inside a pass", old, rep(web("medium", res(P, "b.com"), res(F, "a.com"))), "Not Confirmed", "passes, but one of its results does not"},
		{"unnamed skip", old, rep(web("medium", res(P, "a.com"), res(S, ""))), "Not Confirmed", "passes, but one of its results does not"},
		{"site on a TLS port gone", rep(web("medium", res(F, "a.com on port 443"), res(P, "b.com on port 443")), "a.com", "b.com"), rep(web("medium", res(P, "b.com on port 443")), "b.com"), "Not Confirmed", "site not scanned this time: a.com on port 443"},
		{"fixed beside a new skipped site", old, rep(web("medium", res(P, "a.com"), res(P, "b.com"), res(S, "www.a.com")), "a.com", "b.com", "www.a.com"), "Fixed", ""},
		{"root, then not root", root, rep(web("medium", res(P, "b.com")), "a.com", "b.com"), "Not Confirmed", "not listed by this scan, which did not run as root: a.com"},
		{"place gone", old, rep(web("medium", res(P, "b.com")), "a.com", "b.com"), "Fixed", "no longer listed: a.com"},
		{"another place", rep(web("medium", res(F, "a.com"))), rep(web("medium", res(P, "b.com"))), "Fixed", "failed before in a.com, passes now in b.com"},
		{"no results", old, rep(empty), "Not Confirmed", "passes, but the report does not say what was looked at"},
		{"skipped both times", rep(web("medium", res(F, "a.com"), res(S, "c.com"))), rep(web("medium", res(P, "a.com"), res(S, "c.com"))), "Fixed", ""},
		{"moved", old, rep(web("medium", res(F, "b.com"), res(P, "a.com"))), "Still Open", "new place: b.com; no longer failing: a.com"},
		{"accepted", old, rep(accepted), "Still Open", "severity was medium; accepted in the suppression file"},
	} {
		for _, g := range Compare(x.old, x.cur).Groups() {
			if (len(g.Changes) == 1) != (g.Title == x.group) {
				t.Errorf("%s: %d in %s, want it in %s", x.name, len(g.Changes), g.Title, x.group)
			} else if g.Title == x.group && g.Changes[0].Note != x.note {
				t.Errorf("%s: note %q, want %q", x.name, g.Changes[0].Note, x.note)
			}
		}
	}
}

func TestPlanOrdersFiltersAndLeavesOutAccepted(t *testing.T) {
	low, crit, sup := one("LOW", check.Fail), one("CRIT", check.Fail), one("SUP", check.Fail)
	low.Severity, crit.Severity, crit.Effort = "low", "critical", check.EffortHigh
	sup.Suppressed = []Suppressed{{Target: "tSUP"}}
	r := &Report{Findings: []Finding{low, one("PASS", check.Pass), sup, crit, one("HIGH", check.Fail)}}
	names := func(o PlanOptions) string {
		s, _ := r.Plan(o)
		var out []string
		for _, f := range s {
			out = append(out, f.ID)
		}
		return strings.Join(out, ",")
	}
	if got := names(PlanOptions{}); got != "HIGH,CRIT,LOW" {
		t.Errorf("order %s", got)
	}
	if got := names(PlanOptions{Severity: check.High}); got != "HIGH,CRIT" {
		t.Errorf("severity %s", got)
	}
	if got := names(PlanOptions{Effort: check.EffortHigh}); got != "CRIT" {
		t.Errorf("effort %s", got)
	}
	var b bytes.Buffer
	r.PrintPlan(&b, PlanOptions{Top: 1})
	for _, want := range []string{"Showing 1 of 3", "2 more not shown", "1 failed check left out"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("plan lacks %q:\n%s", want, b.String())
		}
	}
}

// A report file can be edited by anyone; it must not drive the terminal.
func TestFileTextCannotCarryTerminalSequences(t *testing.T) {
	f := one("X", check.Fail)
	f.Title, f.Fix, f.Verify, f.Results[0].Target = "a\x1b[2Jb\nc", "d\x1b]0;x\x07e", "v\u009b31m", "p\u202eq\r"
	r := &Report{Findings: []Finding{f}}
	r.Scan.Host = "h\x1b[1m"
	var b bytes.Buffer
	r.PrintPlan(&b, PlanOptions{})
	PrintDiff(&b, r, &Report{})
	r.PrintPlan(&b, PlanOptions{Markdown: true})
	if strings.ContainsAny(b.String(), "\x1b\x07\r\u009b\u202e") {
		t.Errorf("control characters printed: %q", b.String())
	}
}

// The report page must work with no script and reach every finding.
func TestHTMLHasNoScriptAndLinksResolve(t *testing.T) {
	r := &Report{Findings: []Finding{one("HOST-A-001", check.Fail)}}
	r.Summarise()
	b, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	if strings.Contains(h, "<script") {
		t.Error("report contains a script")
	}
	for _, part := range strings.Split(h, `href="#`)[1:] {
		id := part[:strings.Index(part, `"`)]
		if !strings.Contains(h, `id="`+id+`"`) {
			t.Errorf("link to missing section #%s", id)
		}
	}
}
