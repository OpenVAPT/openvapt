package report

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
)

func tableReport() *Report {
	r := hostileReport()
	r.Findings = append(r.Findings,
		Finding{ID: "A-1", Title: "Fails", Domain: "host", Severity: "high", Status: "fail", Fix: "do it", Results: []check.Result{
			{Status: check.Fail, Target: "=cmd|' /C calc'!A0", Message: "one\n  +two\x1b[31m", Evidence: []string{"a,b", "\"q\""}},
			{Status: check.Pass, Target: "/etc/ok", Message: "fine"}}},
		Finding{ID: "A-2", Title: "Accepted", Domain: "host", Severity: "low", Status: "fail",
			Results:    []check.Result{{Status: check.Fail, Target: "/x", Message: "m"}},
			Suppressed: []Suppressed{{Target: "/x", Reason: "known", Expires: "2027-01-01"}}},
		Finding{ID: "A-3", Title: "Skipped", Domain: "web", Severity: "low", Status: "skip"})
	return r
}

func TestCSV(t *testing.T) {
	b, err := tableReport().CSV()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 6 {
		t.Fatalf("%d rows, want a header and 5 results", len(rows))
	}
	bad := rows[2]
	if bad[6] != "'=cmd|' /C calc'!A0" || bad[7] != "one\n'  +two[31m" || bad[8] != "a,b\n\"q\"" {
		t.Errorf("formula or control character kept: %q", bad)
	}
	if rows[4][18] != "known" || rows[4][19] != "2027-01-01" {
		t.Errorf("accepted finding not marked: %q", rows[4])
	}
	if rows[5][0] != "A-3" || rows[5][5] != "skip" {
		t.Errorf("a finding without results is missing: %q", rows[5])
	}
}

func TestJUnit(t *testing.T) {
	b, err := tableReport().JUnit()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Tests    int `xml:"tests,attr"`
		Failures int `xml:"failures,attr"`
		Errors   int `xml:"errors,attr"`
		Skipped  int `xml:"skipped,attr"`
		Suites   []struct {
			Name  string `xml:"name,attr"`
			Cases []struct {
				Failure *struct{} `xml:"failure"`
			} `xml:"testcase"`
		} `xml:"testsuite"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Tests != 4 || doc.Failures != 1 || doc.Errors != 1 || doc.Skipped != 2 {
		t.Errorf("counts %+v", doc)
	}
	if strings.ContainsRune(string(b), 0x1b) || strings.Contains(string(b), "<script>") {
		t.Errorf("unsafe text kept:\n%s", b)
	}
}

func TestCSVCellAfterSemicolon(t *testing.T) {
	for in, want := range map[string]string{"a;=1+1": "a;'=1+1", "a; @x;b": "a; '@x;b", "a;b-c": "a;b-c", "=1;-2": "'=1;'-2"} {
		if got := csvCell(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
