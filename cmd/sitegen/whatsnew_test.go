package main

import (
	"os"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/channels"
)

func TestNavMarksOnePlace(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, section, label, want string }{
		{"coverage.html", "coverage", "Coverage", "page"},
		{"checks/index.html", "checks", "Check Catalogue", "page"},
		{"checks/HOST-SSH-001.html", "checks", "Check Catalogue", "true"},
		{"academy/f1.html", "academy", "Academy", "true"},
		{"glossary.html", "academy", "VAPT Glossary", "page"},
		{"academy/worksheet-f1.html", "teach", "For Teachers", "true"},
		{"whats-new.html", "new", "What's New", "page"},
		{"index.html", "home", "", ""},
		{"404.html", "", "", ""},
		{"legal/eula.html", "legal", "", ""},
	} {
		label, value, n := "", "", 0
		for _, g := range navFor(tc.path, tc.section) {
			for _, i := range g.Items {
				if i.Current != "" {
					label, value = i.Label, i.Current
					n++
					if !g.Current {
						t.Errorf("%s: group of %s is not marked", tc.path, i.Label)
					}
				}
			}
		}
		if label != tc.label || value != tc.want || n > 1 {
			t.Errorf("%s: marked %q %q (%d), want %q %q", tc.path, label, value, n, tc.label, tc.want)
		}
	}
	for _, g := range navGroups() {
		for _, i := range g.Items {
			if !strings.Contains(string(src), `"`+i.Path+`"`) {
				t.Errorf("menu entry %s points at %s, which main.go does not build", i.Label, i.Path)
			}
		}
	}
}

func TestReleaseEntries(t *testing.T) {
	rel := func(v, d string) channels.Release {
		return channels.Release{Channel: channels.Alpha, Version: v, Date: d}
	}
	sc := siteChannels{History: []channels.Release{rel("v0.2.0-alpha.1", "2026-11-04"), rel("v0.2.0-alpha.2", "2026-12-10")}}
	next := releaseNotes[0].Version
	log := "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- New <b>thing</b>.\n\n## [v0.2.0-alpha.2] - 2026-12-10\n\n### Added\n\n- Older.\n"

	got := releaseEntries(sc, log)
	if len(got) != 3 || got[0].Released || got[0].Version != next || got[1].Version != "v0.2.0-alpha.2" || !got[1].Released {
		t.Fatalf("want the coming release, then alpha.2 and alpha.1: %+v", got)
	}
	d := string(got[0].Details)
	if !strings.Contains(d, "&lt;b&gt;") || strings.Contains(d, " id=") || strings.Contains(d, "Older") {
		t.Errorf("details must be escaped, without ids, and hold one release only: %s", d)
	}

	// After the promotion the same text belongs to the release, and an empty
	// Unreleased section shows nothing.
	sc.History = append(sc.History, rel(planSince, "2026-12-24"), rel(next, "2026-12-30"), rel("v9.9.9", "2026-12-31"))
	log = strings.Replace(log, "## [Unreleased]", "## [Unreleased]\n\n_No changes recorded yet._\n\n## ["+next+"] - 2026-12-30", 1)
	got = releaseEntries(sc, log)
	if len(got) != 5 || !got[0].Released || got[0].Headline != "OpenVAPT v9.9.9" || got[1].Headline != releaseNotes[0].Headline || !strings.Contains(string(got[1].Details), "New") {
		t.Fatalf("after the release: %+v", got)
	}
	// New work with no summary yet.
	got = releaseEntries(sc, strings.Replace(log, "_No changes recorded yet._", "- More.", 1))
	if got[0].Released || got[0].Headline != "In Development" || got[0].Version != "" {
		t.Fatalf("work without a summary: %+v", got[0])
	}
}
