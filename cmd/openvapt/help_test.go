package main

import (
	"bytes"
	"errors"
	"flag"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/report"
)

func usageCode(t *testing.T, err error) string {
	t.Helper()
	var ee *exitError
	if err == nil || !errors.As(err, &ee) || ee.code != 2 {
		t.Fatalf("want a usage error (exit 2), got %v", err)
	}
	return err.Error()
}

func TestEveryCommandHasHelp(t *testing.T) {
	for i := range commands {
		c := &commands[i]
		var b bytes.Buffer
		commandHelp(&b, c)
		if !strings.Contains(b.String(), "openvapt "+c.Name) || !strings.Contains(b.String(), c.Summary) {
			t.Errorf("%s: %s", c.Name, b.String())
		}
		if c.Flags != nil {
			c.Flags().VisitAll(func(f *flag.Flag) {
				if !strings.Contains(b.String(), "--"+f.Name) {
					t.Errorf("%s help lacks --%s", c.Name, f.Name)
				}
			})
		}
		for _, e := range c.Examples {
			w := strings.Fields(strings.TrimPrefix(e, "sudo "))
			if w[0] != "openvapt" || lookup(w[1]) != c {
				t.Errorf("%s example runs another command: %s", c.Name, e)
			}
		}
	}
	if !wantsHelp([]string{"x", "--help"}) || wantsHelp([]string{"--", "-h"}) {
		t.Error("help request detection")
	}
}

func TestTyposGetASuggestion(t *testing.T) {
	for typo, want := range map[string]string{"scna": "scan", "chekcs": "checks", "Diff": "diff", "verfy": "verify"} {
		if m := usageCode(t, unknownCommand(typo)); !strings.Contains(m, "openvapt "+want+"\n") {
			t.Errorf("%s: %s", typo, m)
		}
	}
	if m := usageCode(t, unknownCommand("zzzzzz")); strings.Contains(m, "Did you mean") {
		t.Error(m)
	}
	if m := usageCode(t, cmdExplain([]string{"ssh", "root"})); !strings.Contains(m, "HOST-SSH-001") {
		t.Error(m)
	}
	usageCode(t, cmdDiff(nil))
	usageCode(t, cmdPlan(nil))
	usageCode(t, cmdPlan([]string{"x", "--severity", "bad"}))
	usageCode(t, cmdChecks([]string{"--domain", "bad"}))
	usageCode(t, cmdChecks([]string{"no-such-word-anywhere"}))
}

func TestFlagsMayStandAnywhere(t *testing.T) {
	var f planFlags
	pos := parseMixed(planFlagSet(&f), []string{"--top", "3", "a", "--effort=low", "b"})
	if strings.Join(pos, ",") != "a,b" || f.top != 3 || f.effort != "low" {
		t.Fatalf("%v %+v", pos, f)
	}
	pos = parseMixed(planFlagSet(&f), []string{"--top", "4", "--", "-a", "--top", "9"})
	if strings.Join(pos, ",") != "-a,--top,9" || f.top != 4 {
		t.Fatalf("after --: %v %+v", pos, f)
	}
}

func TestNextStepsAreSilentWhenEverythingIsAccepted(t *testing.T) {
	f := fnd("high", check.Fail)
	f.Results = []check.Result{{Status: check.Fail, Target: "x"}}
	f.Suppressed = []report.Suppressed{{Target: "x"}}
	r := &report.Report{Findings: []report.Finding{f}}
	r.Summarise()
	var b bytes.Buffer
	printNextSteps(&b, []string{"/tmp/report.json"}, r, false, "openvapt")
	if b.Len() != 0 {
		t.Fatal(b.String())
	}
}

func TestNextStepsQuoteThePath(t *testing.T) {
	r := &report.Report{Findings: []report.Finding{fnd("high", check.Fail)}}
	r.Summarise()
	var b bytes.Buffer
	printNextSteps(&b, []string{"/tmp/it's $(x)/report.json"}, r, false, "openvapt")
	if !strings.Contains(b.String(), `openvapt plan '/tmp/it'\''s $(x)'`) {
		t.Fatal(b.String())
	}
}
