// Package channels is OpenVAPT's release model. There is one channel, Stable:
// a build is released only when every gate passes on that exact commit.
//
// The gates are decided by evidence, not by opinion: CI results, the
// simulated lab, the installer test, release signing and the AI legal
// reviewer's record for that commit. The state and the full release history
// live in release/channels.json, so each release is traceable to the evidence
// that allowed it, as an assessment record should be (NIST SP 800-115,
// reporting and records).
//
// Alpha, Beta and Release Candidate were retired on 2026-12-23 (ADR 0011).
// Their names stay here because the builds published under them, and their
// history entries, still exist and must keep reading correctly.
package channels

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Channel is one release channel.
type Channel string

const (
	Alpha  Channel = "alpha"
	Beta   Channel = "beta"
	RC     Channel = "rc"
	Stable Channel = "stable"
	Dev    Channel = "dev" // a local build that was never promoted
)

// Order lists every channel a published build can belong to, from least to
// most mature. Only Stable accepts new builds; the others are retired.
var Order = []Channel{Alpha, Beta, RC, Stable}

// Info describes a channel for people.
type Info struct {
	ID       Channel
	Name     string
	Audience string
	Meaning  string
}

// Retired reports whether c takes no new builds any more.
func Retired(c Channel) bool { return c == Alpha || c == Beta || c == RC }

// Infos describes each channel in order.
var Infos = []Info{
	{Alpha, "Alpha", "Nobody new: retired on 2026-12-23", "An early pre-release. It may be incomplete or wrong."},
	{Beta, "Beta", "Nobody new: retired on 2026-12-23", "A pre-release channel that never had a build."},
	{RC, "Release Candidate", "Nobody new: retired on 2026-12-23", "A pre-release channel that never had a build."},
	{Stable, "Stable", "Everyone, for their own use", "A build that passed every gate on its exact commit. It is provided as is and may still be wrong."},
}

// InfoFor returns the description of a channel.
func InfoFor(c Channel) Info {
	for _, i := range Infos {
		if i.ID == c {
			return i
		}
	}
	return Info{ID: c, Name: "Unreleased Build", Audience: "The person who built it", Meaning: "Built from source and never promoted."}
}

var semver = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?$`)

// Of returns the channel a version string belongs to: v1.2.0-alpha.3 is
// Alpha, v1.2.0-rc.1 is RC, v1.2.0 is Stable, anything else is Dev.
func Of(version string) Channel {
	m := semver.FindStringSubmatch(version)
	switch {
	case m == nil:
		return Dev
	case m[4] == "":
		return Stable
	default:
		return Channel(m[4])
	}
}

// Base returns the stable version a pre-release leads to: v1.2.0-rc.1 -> v1.2.0.
func Base(version string) string {
	m := semver.FindStringSubmatch(version)
	if m == nil {
		return ""
	}
	return fmt.Sprintf("v%s.%s.%s", m[1], m[2], m[3])
}

// Release is one build in one channel.
type Release struct {
	Channel  Channel  `json:"channel"`
	Version  string   `json:"version"`
	Commit   string   `json:"commit"`
	Date     string   `json:"date"` // YYYY-MM-DD, UTC
	Decision string   `json:"decision"`
	Evidence []string `json:"evidence"`
}

// State is the content of release/channels.json.
type State struct {
	Schema  string              `json:"schema"`
	Next    string              `json:"next"` // the version the next release gets
	Current map[Channel]Release `json:"current"`
	History []Release           `json:"history"`
}

// Load reads a state file.
func Load(path string) (*State, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path is the repository's own release/channels.json
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.Current == nil {
		s.Current = map[Channel]Release{}
	}
	if Of(s.Next) != Stable {
		return nil, fmt.Errorf("%s: next must be a stable version such as v0.1.0, got %q", path, s.Next)
	}
	return &s, nil
}

// Save writes a state file with stable formatting.
func (s *State) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644) // #nosec G306 -- public, version-controlled release record
}

// Text renders the plain "channel version" list the installer reads, one
// line per released channel, so a shell script never has to parse JSON.
func (s *State) Text() string {
	var b strings.Builder
	b.WriteString("# OpenVAPT release channels: <channel> <version> <commit> <date>\n")
	for _, c := range Order {
		if r, ok := s.Current[c]; ok {
			fmt.Fprintf(&b, "%s %s %s %s\n", c, r.Version, r.Commit, r.Date)
		}
	}
	return b.String()
}

// Highest returns the most mature channel that has a release, or "".
func (s *State) Highest() Channel {
	var h Channel
	for _, c := range Order {
		if _, ok := s.Current[c]; ok {
			h = c
		}
	}
	return h
}

// LegalReview is release/legal-review.json, written by the AI legal reviewer.
type LegalReview struct {
	Version string `json:"version"`
	// Commit is the exact build commit the review read. A record without it
	// covers a working tree only and can never release anything.
	Commit               string `json:"commit,omitempty"`
	Reviewed             string `json:"reviewed"`
	Reviewer             string `json:"reviewer"`
	OpenHighRisks        int    `json:"open_high_risks"`
	PublicLaunchApproved bool   `json:"public_launch_approved"`
	Notes                string `json:"notes"`
	// AcceptedHighRisks names every High risk the owner has accepted rather
	// than closed, so that "0 open" is never read as "0 accepted". It does not
	// affect any gate (AGENTS.md 5.8).
	AcceptedHighRisks []string `json:"accepted_high_risks,omitempty"`
	// Documents maps each legal document reviewed (repository path) to the
	// SHA-256 hex digest of its content at review time. A unit test compares
	// them with the working tree so a changed document calls for a new review.
	Documents map[string]string `json:"documents,omitempty"`
}

// LoadLegal reads the legal review record.
func LoadLegal(path string) (LegalReview, error) {
	var l LegalReview
	b, err := os.ReadFile(path) // #nosec G304 -- the repository's own release/legal-review.json
	if err != nil {
		return l, err
	}
	// Without the field the count would read as 0, so it must be there.
	var has struct {
		Open *int `json:"open_high_risks"`
	}
	if err := json.Unmarshal(b, &has); err != nil {
		return l, err
	}
	if has.Open == nil {
		return l, fmt.Errorf("%s does not state open_high_risks", path)
	}
	return l, json.Unmarshal(b, &l)
}

// LegalDocuments are the documents every legal review must hash.
var LegalDocuments = []string{"LICENSE", "EULA.md", "ACCEPTABLE_USE.md", "DISCLAIMER.md", "PRIVACY.md", "TEACHING.md",
	"CITING.md", "LICENSING.md", "NOTICE", "internal/terms/terms.go"}

// StaleDocuments returns the documents that are not the ones the AI legal
// reviewer saw: a hash that differs from what read returns, a document that
// cannot be read, or one of LegalDocuments the record leaves out.
func (l LegalReview) StaleDocuments(read func(path string) ([]byte, error)) []string {
	var stale []string
	for _, path := range LegalDocuments {
		if _, ok := l.Documents[path]; !ok {
			stale = append(stale, path+": not in the record")
		}
	}
	for path, want := range l.Documents {
		b, err := read(path)
		if err != nil {
			stale = append(stale, path+": "+err.Error())
			continue
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(b)); got != want {
			stale = append(stale, path)
		}
	}
	sort.Strings(stale)
	return stale
}

// Evidence is what CI observed for the candidate commit.
type Evidence struct {
	Commit       string
	CIGreen      bool   // format, vet, race tests, static analysis, security scan
	LabPass      bool   // every check passes on the hardened lab and fails on the vulnerable lab, except the informational checks that the engine test names
	InstallerE2E bool   // the installer installs a verified build and refuses a tampered one
	Signed       bool   // this version's own files carry verified Sigstore bundles, provenance and an SBOM
	Run          string // link to the workflow run that produced the evidence
	Legal        LegalReview
	LegalErr     error
	// Document reads a file of the candidate commit, to prove that the legal
	// documents being released are the ones the review hashed.
	Document func(path string) ([]byte, error)
	Now      time.Time
}

// Check is one gate condition and its outcome.
type Check struct {
	Name   string
	Passed bool
	Detail string
}

// Gate evaluates every condition for releasing the build in e as s.Next. The
// release is allowed only if every check passes; there is no override.
func Gate(s *State, e Evidence) (bool, []Check) {
	var out []Check
	add := func(name string, ok bool, detail string) { out = append(out, Check{name, ok, detail}) }

	add("CI Green", e.CIGreen, "format, vet, race tests, static analysis, security and vulnerability scans")
	add("Lab Proof", e.LabPass, "every check passes on the hardened lab and fails on the vulnerable lab, except the informational checks that the engine test names")

	switch cur, ok := s.Current[Stable]; {
	case e.Commit == "":
		add("New Build", false, "no commit to release")
	case ok && cur.Commit == e.Commit:
		add("New Build", false, "commit "+short(e.Commit)+" is already Stable "+cur.Version)
	default:
		add("New Build", true, "commit "+short(e.Commit)+" has not been released as Stable")
	}

	switch {
	case e.LegalErr != nil:
		add("Legal Review", false, "no legal review record: "+e.LegalErr.Error())
	case e.Legal.Version != s.Next:
		add("Legal Review", false, "the legal review covers "+e.Legal.Version+", not "+s.Next)
	case e.Legal.Commit == "" || e.Legal.Commit != e.Commit:
		add("Legal Review", false, "the legal review does not name commit "+short(e.Commit))
	case e.Legal.OpenHighRisks != 0:
		add("Legal Review", false, fmt.Sprintf("%d open High legal risks", e.Legal.OpenHighRisks))
	case e.Document == nil:
		add("Legal Review", false, "the reviewed documents were not compared with commit "+short(e.Commit))
	case len(e.Legal.StaleDocuments(e.Document)) > 0:
		add("Legal Review", false, "documents that differ from the reviewed ones: "+strings.Join(e.Legal.StaleDocuments(e.Document), ", "))
	default:
		add("Legal Review", true, "commit "+short(e.Commit)+" reviewed "+e.Legal.Reviewed+" by "+e.Legal.Reviewer)
	}
	add("Public Release Sign-Off", e.LegalErr == nil && e.Legal.PublicLaunchApproved, "the AI legal reviewer's record approves public release")
	add("Installer Test", e.InstallerE2E, "verified install succeeds and a tampered binary is refused")
	add("Signed Release", e.Signed, "Sigstore bundles, build provenance and SBOM on the files of "+s.Next)

	ok := true
	for _, x := range out {
		ok = ok && x.Passed
	}
	return ok, out
}

// Promote records a build that passed the gate and returns the release. The
// retired channels stop being offered from the first Stable release on; their
// builds stay in the history, which is never edited.
func (s *State) Promote(e Evidence, checks []Check) Release {
	r := Release{Channel: Stable, Version: s.Next, Commit: e.Commit, Date: e.Now.UTC().Format("2006-01-02"),
		Decision: "released automatically: every gate passed"}
	for _, x := range checks {
		r.Evidence = append(r.Evidence, x.Name+": "+x.Detail)
	}
	if e.Run != "" {
		r.Evidence = append(r.Evidence, "Workflow Run: "+e.Run)
	}
	for c := range s.Current {
		if Retired(c) {
			delete(s.Current, c)
		}
	}
	s.Current[Stable] = r
	s.History = append(s.History, r)
	s.Next = bumpMinor(s.Next)
	return r
}

func bumpMinor(v string) string {
	m := semver.FindStringSubmatch(v)
	minor, _ := strconv.Atoi(m[2])
	return fmt.Sprintf("v%s.%d.0", m[1], minor+1)
}

func short(c string) string { return c[:min(12, len(c))] }
