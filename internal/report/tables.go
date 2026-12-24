package report

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"regexp"
	"strings"
	"unicode"

	"github.com/openvapt/openvapt/internal/check"
)

// csvHeader names the columns of report.csv. New columns go at the end, so a
// script that reads by position keeps working.
var csvHeader = []string{"check_id", "title", "area", "category", "severity", "status", "target", "message", "evidence",
	"fix", "effort", "confidence", "cvss", "cwe", "owasp", "cis_v8", "csf_2", "nist_800_53", "accepted_reason", "accepted_until", "url", "advisories"}

// CSV writes one row for every result, for spreadsheets and scripts (RFC 4180).
func (r *Report) CSV() ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.UseCRLF = true
	rows := [][]string{csvHeader}
	for _, f := range r.Findings {
		results := f.Results
		if len(results) == 0 {
			results = []check.Result{{Status: check.Status(f.Status)}}
		}
		for _, res := range results {
			reason, until := "", ""
			if s := f.SuppressionFor(res); s != nil {
				reason, until = s.Reason, s.Expires
			}
			rows = append(rows, []string{f.ID, f.Title, f.Domain, string(f.Category), f.Severity, string(res.Status), res.Target, res.Message,
				strings.Join(res.Evidence, "\n"), f.Fix, string(f.Effort), f.Confidence, f.CVSS, strings.Join(f.Standards.CWE, " "),
				strings.Join(f.Standards.OWASP, " "), strings.Join(f.Standards.CIS, " "), strings.Join(f.Standards.CSF, " "),
				strings.Join(f.Standards.NIST, " "), reason, until, "https://openvapt.com/checks/" + f.ID + ".html", strings.Join(res.Advisories, " ")})
		}
	}
	for i, row := range rows {
		for j := range row {
			row[j] = csvCell(row[j])
		}
		if err := w.Write(rows[i]); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// csvCell drops control characters and marks as text what a spreadsheet
// would run as a formula: names on the machine can come from anyone.
func csvCell(s string) string {
	s = strings.Map(func(c rune) rune {
		if c != '\n' && (unicode.IsControl(c) || unicode.Is(unicode.Cf, c)) {
			return -1
		}
		return c
	}, s)
	// Every line is checked, because some programs split a cell at a line end.
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if t := strings.TrimLeft(l, " \u00a0"); t != "" && strings.ContainsRune("=+-@\uff1d\uff0b\uff0d\uff20", []rune(t)[0]) {
			lines[i] = "'" + l
		}
	}
	// Where the comma is the decimal sign, spreadsheets split at semicolons.
	return csvAfterSemicolon.ReplaceAllString(strings.Join(lines, "\n"), "$1'$2")
}

var csvAfterSemicolon = regexp.MustCompile("(;[ \u00a0\"]*)([=+\\-@\uff1d\uff0b\uff0d\uff20])")

// JUnit writes the report as JUnit XML, which build systems show as test
// results: a failed check is a failure, one that could not decide is an
// error, and one that does not apply, or whose results are all accepted in
// the suppression file, is skipped.
func (r *Report) JUnit() ([]byte, error) {
	type detail struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr,omitempty"`
		Text    string `xml:",chardata"`
	}
	type testcase struct {
		Name    string  `xml:"name,attr"`
		Class   string  `xml:"classname,attr"`
		Failure *detail `xml:"failure"`
		Error   *detail `xml:"error"`
		Skipped *detail `xml:"skipped"`
	}
	type suite struct {
		Name      string     `xml:"name,attr"`
		Tests     int        `xml:"tests,attr"`
		Failures  int        `xml:"failures,attr"`
		Errors    int        `xml:"errors,attr"`
		Skipped   int        `xml:"skipped,attr"`
		Timestamp string     `xml:"timestamp,attr,omitempty"`
		Cases     []testcase `xml:"testcase"`
	}
	doc := struct {
		XMLName  xml.Name `xml:"testsuites"`
		Name     string   `xml:"name,attr"`
		Tests    int      `xml:"tests,attr"`
		Failures int      `xml:"failures,attr"`
		Errors   int      `xml:"errors,attr"`
		Skipped  int      `xml:"skipped,attr"`
		Suites   []*suite `xml:"testsuite"`
	}{Name: "OpenVAPT " + r.Tool.Version}
	byDomain := map[string]*suite{}
	for _, f := range r.Findings {
		d := f.Domain
		s := byDomain[d]
		if s == nil {
			s = &suite{Name: "openvapt." + d}
			if !r.Scan.Started.IsZero() {
				s.Timestamp = r.Scan.Started.UTC().Format("2006-01-02T15:04:05")
			}
			byDomain[d] = s
			doc.Suites = append(doc.Suites, s)
		}
		c := testcase{Name: f.ID + " " + f.Title, Class: "openvapt." + d}
		var lines []string
		for _, res := range f.Results {
			if res.Status == check.Pass || res.Status == check.Skip {
				continue
			}
			l := capitalise(string(res.Status)) + ": " + res.Message
			if res.Target != "" {
				l += " (" + res.Target + ")"
			}
			if s := f.SuppressionFor(res); s != nil {
				l += " [accepted until " + s.Expires + ": " + s.Reason + "]"
			}
			lines = append(lines, termText(l))
		}
		out := &detail{Message: f.Severity + " severity", Type: f.Severity, Text: strings.Join(lines, "\n")}
		switch st := check.Status(f.Status); {
		case f.FullySuppressed():
			out.Message, out.Type = "accepted in the suppression file", ""
			c.Skipped = out
			s.Skipped++
		case st == check.Fail:
			out.Text += "\nFix: " + termText(f.Fix)
			c.Failure = out
			s.Failures++
		case st == check.Incomplete || st == check.Error:
			out.Message, out.Type = "the check could not decide", string(st)
			c.Error = out
			s.Errors++
		case st == check.Skip:
			c.Skipped = &detail{Message: "does not apply to this machine"}
			s.Skipped++
		}
		s.Tests++
		s.Cases = append(s.Cases, c)
	}
	for _, s := range doc.Suites {
		doc.Tests += s.Tests
		doc.Failures += s.Failures
		doc.Errors += s.Errors
		doc.Skipped += s.Skipped
	}
	b, err := xml.MarshalIndent(doc, "", "  ")
	return append([]byte(xml.Header), append(b, '\n')...), err
}
