// Package check defines what a vulnerability check is, how checks register
// themselves, and the shape of the findings they produce.
//
// Every check in OpenVAPT is one small Go file that calls Register from its
// init function. The registry records the file each check lives in, so the
// website generator can cite the exact source code of every check.
package check

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/openvapt/openvapt/internal/sys"
)

// Domain groups checks by the part of the machine they look at.
type Domain string

const (
	DomainHost    Domain = "host"
	DomainNetwork Domain = "network"
	DomainWeb     Domain = "web"
)

// Severity follows the qualitative rating scale of CVSS v3.1
// (FIRST, "CVSS v3.1 Specification", section 5). Register enforces that
// every check's severity matches the base score of its own CVSS vector.
type Severity string

const (
	Critical Severity = "critical" // CVSS 9.0 - 10.0
	High     Severity = "high"     // CVSS 7.0 - 8.9
	Medium   Severity = "medium"   // CVSS 4.0 - 6.9
	Low      Severity = "low"      // CVSS 0.1 - 3.9
	Info     Severity = "info"     // CVSS 0.0, informational only
)

// Rank orders severities from most to least serious.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 0
	case High:
		return 1
	case Medium:
		return 2
	case Low:
		return 3
	default:
		return 4
	}
}

// Status is the outcome of running one check against one target.
type Status string

const (
	Pass       Status = "pass"       // the weakness was looked for and not found
	Fail       Status = "fail"       // the weakness was found
	Skip       Status = "skip"       // the check does not apply on this machine
	Incomplete Status = "incomplete" // the check ran, but some required input was partial or unreadable
	Error      Status = "error"      // the check could not complete
)

// Ref is a citation to a public source that explains the weakness or the fix.
type Ref struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// Standards maps a check to the public frameworks VAPT reports are judged
// against. Empty fields mean "no direct mapping".
type Standards struct {
	CWE      []string `json:"cwe,omitempty"`       // e.g. "CWE-16"
	OWASP    []string `json:"owasp,omitempty"`     // OWASP Top 10:2025, e.g. "A02:2025"
	ASVS     []string `json:"asvs,omitempty"`      // OWASP ASVS 5.0.0 requirement ids, e.g. "13.4.2"
	WSTG     []string `json:"wstg,omitempty"`      // OWASP WSTG v4.2 test ids, e.g. "WSTG-CONF-04"
	NIST     []string `json:"nist,omitempty"`      // NIST SP 800-53 Rev. 5 controls
	CISTopic string   `json:"cis_topic,omitempty"` // CIS Benchmark topic, paraphrased, never copied
	CIS      []string `json:"cis_v8,omitempty"`    // CIS Controls v8.1 safeguard ids, e.g. "4.1", or "none"; the JSON key keeps its v8 name
	CSF      []string `json:"csf_2,omitempty"`     // NIST CSF 2.0 subcategory ids, e.g. "PR.PS-01"
}

// Check is the definition of one vulnerability check.
type Check struct {
	ID        string    `json:"id"`        // stable id, e.g. "HOST-SSH-001"
	Title     string    `json:"title"`     // short name
	Domain    Domain    `json:"domain"`    // host, network or web
	Severity  Severity  `json:"severity"`  // severity when the check fails
	Category  Category  `json:"category"`  // control area, mapped to CIS Controls v8.1 and NIST CSF 2.0
	Effort    Effort    `json:"effort"`    // rough remediation effort, orders the remediation plan
	CVSS      string    `json:"cvss"`      // representative CVSS v3.1 base vector
	Summary   string    `json:"summary"`   // what the check looks for, one sentence
	Rationale string    `json:"rationale"` // why the weakness matters
	Detection string    `json:"detection"` // how the code detects it, in plain words
	Fix       string    `json:"fix"`       // how to remediate
	Verify    string    `json:"verify"`    // how to confirm the fix
	Refs      []Ref     `json:"refs"`
	Standards Standards `json:"standards"`

	// Run performs the check. It must be read-only and must only touch the
	// local machine through the sys.System it is given.
	Run func(ctx context.Context, s sys.System) []Result `json:"-"`

	// SourceFile is filled in by Register: the path of the Go file that
	// defines this check, relative to the repository root.
	SourceFile string `json:"source_file"`
}

// Result is one observation produced by a check.
type Result struct {
	Status   Status   `json:"status"`
	Target   string   `json:"target"`             // what was looked at (file, port, vhost)
	Message  string   `json:"message"`            // one-line outcome
	Evidence []string `json:"evidence,omitempty"` // redacted lines that support the outcome
	// Advisories names the one advisory a known-vulnerability result is about:
	// its own id first, then its other names (CVE, GHSA). Empty for other results.
	Advisories []string `json:"advisories,omitempty"`
	// Further names the advisories that a result sums up in one line, so that
	// two reports can be compared.
	Further []string `json:"further_advisories,omitempty"`

	missing bool // see MissingR
}

// Advisory is the id of the advisory this result is about, or "".
func (r Result) Advisory() string {
	if len(r.Advisories) == 0 {
		return ""
	}
	return r.Advisories[0]
}

// About names the advisory that a result is about.
func (r Result) About(id string, aliases []string) Result {
	r.Advisories = append([]string{id}, aliases...)
	return r
}

var (
	mu       sync.Mutex
	registry = map[string]*Check{}
)

// Register adds a check to the global registry. It panics on duplicate ids
// or missing metadata, so a broken check fails the build's tests at once.
func Register(c *Check) {
	if c.ID == "" || c.Title == "" || c.Run == nil || c.Fix == "" || c.Rationale == "" {
		panic(fmt.Sprintf("check %q is missing required fields", c.ID))
	}
	applyLegacy(c)
	applyFrameworks(c)
	if c.Category == "" || CategoryByID(c.Category).ID == "" || c.Effort == "" {
		panic(fmt.Sprintf("check %q must have a valid Category and Effort", c.ID))
	}
	score, err := BaseScore(c.CVSS)
	if err != nil {
		panic(fmt.Sprintf("check %q: %v", c.ID, err))
	}
	if want := SeverityFor(score); c.Severity != want {
		panic(fmt.Sprintf("check %q: severity %s does not match its CVSS v3.1 base score %.1f (%s)", c.ID, c.Severity, score, want))
	}
	if len(c.Refs) == 0 {
		panic(fmt.Sprintf("check %q must cite at least one reference", c.ID))
	}
	c.Run = careful(c.Run)
	_, file, _, _ := runtime.Caller(1)
	if i := strings.Index(file, "/internal/checks/"); i >= 0 {
		c.SourceFile = file[i+1:]
	} else {
		c.SourceFile = file
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[c.ID]; dup {
		panic("duplicate check id " + c.ID)
	}
	registry[c.ID] = c
}

// All returns every registered check, sorted by domain then id.
func All() []*Check {
	mu.Lock()
	defer mu.Unlock()
	out := make([]*Check, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return domainOrder(out[i].Domain) < domainOrder(out[j].Domain)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Get returns one check by id, or nil.
func Get(id string) *Check {
	mu.Lock()
	defer mu.Unlock()
	return registry[strings.ToUpper(id)]
}

func domainOrder(d Domain) int {
	switch d {
	case DomainHost:
		return 0
	case DomainNetwork:
		return 1
	default:
		return 2
	}
}

// Helpers used by checks to build results without repeating boilerplate.

func PassR(target, msg string, ev ...string) Result {
	return Result{Status: Pass, Target: target, Message: msg, Evidence: ev}
}
func FailR(target, msg string, ev ...string) Result {
	return Result{Status: Fail, Target: target, Message: msg, Evidence: ev}
}

// MissingR is FailR for a setting or a tool that was not found anywhere. It
// becomes Incomplete when the check met a file or folder it may not open.
func MissingR(target, msg string, ev ...string) Result {
	r := FailR(target, msg, ev...)
	r.missing = true
	return r
}

// UnsetR is MissingR when the evidence says that something is not set or not
// there, and FailR when it does not.
func UnsetR(target, msg string, ev ...string) Result {
	r := FailR(target, msg, ev...)
	r.missing = slices.ContainsFunc(ev, func(e string) bool { return strings.Contains(e, " is not set") || strings.HasPrefix(e, "no ") })
	return r
}
func SkipR(target, msg string) Result { return Result{Status: Skip, Target: target, Message: msg} }
func ErrR(target string, err error) Result {
	return Result{Status: Error, Target: target, Message: err.Error()}
}
func IncompleteR(target, msg string, ev ...string) Result {
	return Result{Status: Incomplete, Target: target, Message: msg, Evidence: ev}
}
