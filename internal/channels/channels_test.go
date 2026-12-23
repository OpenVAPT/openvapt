package channels

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOfAndBase(t *testing.T) {
	for v, want := range map[string]Channel{"v0.1.0-alpha.3": Alpha, "v0.1.0-beta.1": Beta, "v1.2.0-rc.2": RC, "v1.2.0": Stable, "v0.1.0-dev": Dev, "main": Dev} {
		if got := Of(v); got != want {
			t.Errorf("Of(%q) = %q, want %q", v, got, want)
		}
	}
	if Base("v1.2.0-rc.2") != "v1.2.0" || Base("x") != "" {
		t.Error("Base")
	}
}

func day(s string) time.Time { t, _ := time.Parse("2006-01-02", s); return t }

func failed(cs []Check) []string {
	var out []string
	for _, c := range cs {
		if !c.Passed {
			out = append(out, c.Name)
		}
	}
	return out
}

// ready is a state with only a retired Alpha, and evidence that passes.
func ready() (*State, Evidence) {
	alpha := Release{Channel: Alpha, Version: "v0.2.0-alpha.2", Commit: "old", Date: "2026-12-10"}
	s := &State{Schema: "openvapt.channels/1", Next: "v0.2.0", Current: map[Channel]Release{Alpha: alpha}, History: []Release{alpha}}
	docs := map[string]string{}
	for _, p := range LegalDocuments {
		docs[p] = fmt.Sprintf("%x", sha256.Sum256([]byte(p)))
	}
	return s, Evidence{Document: func(p string) ([]byte, error) { return []byte(p), nil }, Commit: "aaa", CIGreen: true, LabPass: true, InstallerE2E: true, Signed: true, Now: day("2026-12-23"),
		Legal: LegalReview{Version: "v0.2.0", Commit: "aaa", Reviewed: "2026-12-23", Reviewer: "AI legal reviewer", PublicLaunchApproved: true, Documents: docs}}
}

// Each missing piece of evidence must stop the release by itself.
func TestEveryGateBlocksAlone(t *testing.T) {
	s, e := ready()
	if ok, cs := Gate(s, e); !ok {
		t.Fatalf("complete evidence must pass, failed: %v", failed(cs))
	}
	for name, c := range map[string]struct {
		gate   string
		change func(*Evidence)
	}{
		"ci":                     {"CI Green", func(e *Evidence) { e.CIGreen = false }},
		"lab":                    {"Lab Proof", func(e *Evidence) { e.LabPass = false }},
		"installer":              {"Installer Test", func(e *Evidence) { e.InstallerE2E = false }},
		"signatures":             {"Signed Release", func(e *Evidence) { e.Signed = false }},
		"no legal record":        {"Legal Review", func(e *Evidence) { e.LegalErr = errors.New("missing") }},
		"legal, other version":   {"Legal Review", func(e *Evidence) { e.Legal.Version = "Unreleased" }},
		"legal, other commit":    {"Legal Review", func(e *Evidence) { e.Legal.Commit = "bbb" }},
		"legal, no commit":       {"Legal Review", func(e *Evidence) { e.Legal.Commit = "" }},
		"legal, open high risk":  {"Legal Review", func(e *Evidence) { e.Legal.OpenHighRisks = 1 }},
		"legal, negative count":  {"Legal Review", func(e *Evidence) { e.Legal.OpenHighRisks = -1 }},
		"legal, stale hash":      {"Legal Review", func(e *Evidence) { e.Legal.Documents["EULA.md"] = "00" }},
		"legal, missing hash":    {"Legal Review", func(e *Evidence) { delete(e.Legal.Documents, "PRIVACY.md") }},
		"legal, no hashes":       {"Legal Review", func(e *Evidence) { e.Legal.Documents = nil }},
		"legal, not compared":    {"Legal Review", func(e *Evidence) { e.Document = nil }},
		"legal, unreadable":      {"Legal Review", func(e *Evidence) { e.Document = func(string) ([]byte, error) { return nil, errors.New("gone") } }},
		"no public sign-off":     {"Public Release Sign-Off", func(e *Evidence) { e.Legal.PublicLaunchApproved = false }},
		"code changed since":     {"Legal Review", func(e *Evidence) { e.Commit = "ccc" }},
		"no commit, legal blank": {"New Build", func(e *Evidence) { e.Commit, e.Legal.Commit = "", "" }},
	} {
		t.Run(name, func(t *testing.T) {
			s, e := ready()
			c.change(&e)
			ok, cs := Gate(s, e)
			if ok || !slices.Contains(failed(cs), c.gate) {
				t.Errorf("ok=%v, failed %v, want %s to fail", ok, failed(cs), c.gate)
			}
		})
	}
}

func TestStableRelease(t *testing.T) {
	s, e := ready()
	if got := s.Text(); !strings.Contains(got, "alpha v0.2.0-alpha.2 old") || s.Highest() != Alpha {
		t.Fatalf("until Stable exists the installer needs the last alpha: %q", got)
	}
	_, cs := Gate(s, e)
	r := s.Promote(e, cs)
	if r.Channel != Stable || r.Version != "v0.2.0" || r.Commit != "aaa" || r.Date != "2026-12-23" || len(r.Evidence) != len(cs) {
		t.Fatalf("release %+v", r)
	}
	if s.Next != "v0.3.0" || s.Highest() != Stable {
		t.Errorf("next %s, highest %s", s.Next, s.Highest())
	}
	if len(s.History) != 2 || s.History[0].Version != "v0.2.0-alpha.2" {
		t.Errorf("the history must keep every earlier build: %+v", s.History)
	}
	if got := s.Text(); strings.Contains(got, "alpha") || !strings.Contains(got, "stable v0.2.0 aaa 2026-12-23\n") {
		t.Errorf("the installer list must offer Stable only: %q", got)
	}
	// The same commit and the same legal record cannot release again.
	if ok, cs := Gate(s, e); ok || !slices.Contains(failed(cs), "New Build") || !slices.Contains(failed(cs), "Legal Review") {
		t.Errorf("a second release of the same build passed: %v", cs)
	}

	p := filepath.Join(t.TempDir(), "c.json")
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	if back, err := Load(p); err != nil || back.Current[Stable].Version != "v0.2.0" {
		t.Fatalf("round trip: %v %+v", err, back)
	}
}

func TestRepositoryStateIsValid(t *testing.T) {
	s, err := Load("../../release/channels.json")
	if err != nil {
		t.Fatal(err)
	}
	for c, r := range s.Current {
		if Of(r.Version) != c {
			t.Errorf("current %s holds %s", c, r.Version)
		}
	}
	lr, err := LoadLegal("../../release/legal-review.json")
	if err != nil {
		t.Fatalf("legal review record: %v", err)
	}
	// The record must be self-describing (AGENTS.md 5.8): it names the
	// accepted High risks and hashes every legal document it reviewed.
	if lr.OpenHighRisks == 0 && len(lr.AcceptedHighRisks) == 0 {
		t.Error("open_high_risks is 0 but no accepted High risks are named; the register records accepted Highs")
	}
	if stale := lr.StaleDocuments(from("../..")); len(stale) > 0 {
		t.Errorf("legal documents changed since the AI legal reviewer's record; a new review entry is needed for: %v", stale)
	}
}

func from(root string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(root, p)) } // #nosec G304 -- test files
}

func TestStaleDocuments(t *testing.T) {
	all := LegalDocuments
	LegalDocuments = nil
	defer func() { LegalDocuments = all }()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("hello\n")))
	lr := LegalReview{Documents: map[string]string{"a.md": sum}}
	if s := lr.StaleDocuments(from(dir)); len(s) != 0 {
		t.Errorf("matching document reported stale: %v", s)
	}
	lr.Documents["a.md"] = "0000"
	lr.Documents["missing.md"] = sum
	s := lr.StaleDocuments(from(dir))
	if len(s) != 2 || s[0] != "a.md" || !strings.HasPrefix(s[1], "missing.md: ") {
		t.Errorf("stale and missing documents not reported: %v", s)
	}
}

// A record that leaves the risk count out must not read as "0 open".
func TestLegalRecordMustStateOpenRisks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l.json")
	for body, ok := range map[string]bool{`{"version":"v1.0.0"}`: false, `{"version":"v1.0.0","open_high_risks":null}`: false, `{"version":"v1.0.0","open_high_risks":0}`: true} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadLegal(p); (err == nil) != ok {
			t.Errorf("%s: err = %v", body, err)
		}
	}
}
