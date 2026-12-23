package main

import (
	"fmt"
	"os"

	"github.com/openvapt/openvapt/internal/channels"
)

// The website shows the release record. It is indexed once
// release/legal-review.json records the owner's public launch approval, and
// shows a pre-release banner on every page until a Stable release exists.
// Nobody switches that by hand: it follows the release record.

var (
	statePath = "release/channels.json"
	legalPath = "release/legal-review.json"
)

// ReleaseGate is one condition in plain words.
type ReleaseGate struct{ Name, Text string }

// releaseGates describes the gate that internal/channels enforces.
var releaseGates = []ReleaseGate{
	{"CI Green", "Format, vet, tests with the race detector, static analysis, security scans and a known vulnerability scan pass on the exact commit."},
	{"Lab Proof", "Every check passes on the simulated hardened lab and fails on the vulnerable lab, except three informational checks named in the engine test."},
	{"New Build", "The commit is not already the current Stable release."},
	{"Installer Test", "A verified build installs, and a tampered one is refused."},
	{"Legal Review", "The AI legal reviewer's record names this exact version and commit, with no open High legal risk. A later change to the code needs a new review."},
	{"Public Release Sign-Off", "The same record approves public release."},
	{"Signed Release", "The binaries of two separate builds are identical, and the signatures, build provenance and SBOM are verified before the files become public."},
}

type siteChannels struct {
	State   *channels.State
	Legal   channels.LegalReview
	Gates   []ReleaseGate
	History []channels.Release
	Highest string // display name of the most mature released channel
	// Default is the release the installer picks: Stable, or the last
	// pre-release while no Stable exists. Nil until any release exists.
	Default     *channels.Release
	DefaultName string
	Public      bool // the owner approved the public launch (site is indexed)
	Stable      bool // a Stable release exists (pre-release banners drop only then)
}

func loadChannels() siteChannels {
	s, err := channels.Load(statePath)
	must(err)
	lr, lerr := channels.LoadLegal(legalPath)
	sc := siteChannels{State: s, Legal: lr, Gates: releaseGates, Highest: "Pre-Release"}
	if h := s.Highest(); h != "" {
		sc.Highest = channels.InfoFor(h).Name
		r := s.Current[h]
		sc.Default, sc.DefaultName = &r, sc.Highest
	}
	// The site is indexed once the owner has approved the public launch and
	// the AI legal reviewer has recorded it. Every page still carries the
	// pre-release banner until a Stable release exists, so nothing is hidden.
	sc.Public = lerr == nil && lr.PublicLaunchApproved
	_, sc.Stable = s.Current[channels.Stable]
	for i := len(s.History) - 1; i >= 0; i-- {
		sc.History = append(sc.History, s.History[i])
	}
	if !sc.Public && !*noindex {
		fmt.Fprintln(os.Stderr, "sitegen: public launch not yet approved in release/legal-review.json, so every page is built noindex")
		*noindex = true
	}
	return sc
}
