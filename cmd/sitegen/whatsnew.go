package main

import (
	"html/template"
	"os"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/channels"
)

// The What's New page. The facts come from two files the release pipeline
// writes: release/channels.json says what was released and when, CHANGELOG.md
// says what changed. releaseNotes adds a short plain summary; a release
// without one still gets its entry, with the changelog text.

// Highlight is one change in plain words.
type Highlight struct{ Title, Text string }

type releaseNote struct {
	Version, Headline string
	Highlights        []Highlight
	Before            string // what to know before updating
}

// releaseNotes is newest first. An entry is shown as "Coming Next" until its
// version is in the release record.
var releaseNotes = []releaseNote{
	{Version: "v0.3.0", Headline: "More Checks, and Results You Can Follow",
		Highlights: []Highlight{
			{"Scan Debian and Ubuntu Again", "Releases up to v0.2.0 hold almost no vulnerability data from after October 2024 for Debian, Ubuntu and Alpine 3.20, so a scan could miss known vulnerabilities there. This release reads the files that OSV still updates; the data ages from the day of the release."},
			{"Red Hat and SUSE Packages", "Installed packages of Red Hat Enterprise Linux 8 to 10, SUSE Linux Enterprise, SUSE Linux Micro and openSUSE Leap are compared with known vulnerabilities."},
			{"392 Checks", "35 are new: 18 for the server, 8 for the network and 9 for websites. They include sudo rules that can be bypassed, programs that still run an old file after an update, cloud and database keys that other accounts can read, and mail services with old or missing TLS."},
			{"One Area at a Time", "`--profile` scans only accounts, containers, network, updates or web, and says how many other checks did not run."},
			{"See the Trend", "`openvapt history` lists the reports in a folder over time. It says when two scans cannot be compared, for example after a change of version."},
			{"Results by Control", "`openvapt controls` counts the results by control for CIS Controls, NIST CSF, NIST SP 800-53, OWASP Top 10 and OWASP ASVS. It is a count, not a statement of compliance."},
			{"Accept One Vulnerability", "An accepted finding can name one CVE, so that the next flaw in the same package is still reported."},
			{"CSV and JUnit Reports", "Open the results in a spreadsheet or a build system. `openvapt export` does this for a report you already have."},
			{"A List of Your Packages", "`--format cyclonedx` writes the packages that the scan found, with their versions, as a CycloneDX file. It is written only when you ask for it. It tells a reader which software the machine runs, so share it with care."},
		},
		Before: "v0.2.0 and older cannot verify a report from this release that names an advisory."},
	{Version: planSince, Headline: "Stable Releases Only, and Know What to Fix First",
		Highlights: []Highlight{
			{"One Kind of Release", "Alpha, Beta and Release Candidate are gone. A build is published as Stable when it passes every release gate. Stable does not mean free of errors."},
			{"A Fix List From Any Report", "`openvapt plan` followed by a report folder lists what to fix first, the places affected, the fix and how to verify it."},
			{"Honest Before and After", "When you compare two scans, a check that could not be decided the second time is listed as Not Confirmed, not as Fixed."},
			{"Reports That Are Easier to Read", "The HTML report has a Fix First list of up to ten steps. Findings open and close, and you can filter them by severity and area. It still has no script and loads nothing."},
			{"Search and Help in the Terminal", "Search the checks by word, area or severity. Every command explains itself with `-h`, and a mistyped command names the nearest one."},
			{"Unread Files Are Reported", "Checks on web application settings now say when a `.env` file could not be read, instead of leaving it out."},
			{"Commands That Work With sudo", "The commands OpenVAPT tells you to run next give the full path when it is installed in your home folder, where sudo does not look."},
		},
		Before: "A report made with `--baseline` in this release cannot be verified by v0.2.0-alpha.2 or older."},
	{Version: "v0.2.0-alpha.2", Headline: "41 New Checks and 12 New Academy Modules",
		Highlights: []Highlight{
			{"357 Checks", "41 are new: 15 for the server, 10 for the network and 16 for websites. They include self-hosted AI services, message brokers and monitoring consoles."},
			{"A Larger Academy", "12 new modules bring the total to 48, with 60 new glossary terms."},
			{"Fewer False Alarms", "Checks were corrected for the standard settings of Debian and the RHEL family."},
			{"A Stricter Installer", "Download and Scan stops, and installs nothing, when the release signature was not verified, unless you override it."},
			{"Current Standards", "Checks are mapped to OWASP Top 10:2025 and OWASP ASVS 5.0.0."},
			{"Unreadable Configuration Is Reported", "nginx and Apache checks report Incomplete instead of Pass when a file could not be read or a limit was reached. Most included files outside the standard folders are still not read."},
		},
		Before: "Report key ids are now 64 characters long. An older 16 character id still works, with a warning."},
	{Version: "v0.2.0-alpha.1", Headline: "A Much Larger Vulnerability Snapshot",
		Highlights: []Highlight{
			{"More Packages Covered", "The built-in snapshot keeps every package with a rated advisory in the distributions it covers, instead of a short list."},
			{"More Places Checked", "Alpine packages, package lists inside local Docker images, and Kerberos settings."},
			{"Missing Malware Scanners", "Two new checks say when no rootkit scanner or malware scanner is installed."},
			{"Clearer Findings", "One vulnerability published under several ids appears once, with the fix for the version you have."},
		}},
}

// ReleaseEntry is one release as the page shows it.
type ReleaseEntry struct {
	releaseNote
	Date, Channel, URL string
	Released           bool
	Details            template.HTML
}

var changelogHead = regexp.MustCompile(`(?m)^## \[([^\]]+)\].*$`)

// changelogSections splits CHANGELOG.md into the body of each version.
func changelogSections(src string) map[string]string {
	out := map[string]string{}
	at := changelogHead.FindAllStringSubmatchIndex(src, -1)
	for i, m := range at {
		end := len(src)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		out[src[m[2]:m[3]]] = strings.TrimSpace(src[m[1]:end])
	}
	return out
}

var headingID = regexp.MustCompile(` id="[^"]*"`)

// releaseEntries lists what is coming next, if the changelog holds unreleased
// changes, and then every recorded release, newest first.
func releaseEntries(sc siteChannels, changelog string) []ReleaseEntry {
	sections := changelogSections(changelog)
	details := func(v string) template.HTML {
		// The same headings repeat in every release, so their ids are dropped.
		return template.HTML(headingID.ReplaceAllString(markdown(sections[v]), "")) // #nosec G203 -- markdown() HTML-escapes all text first
	}
	notes := map[string]releaseNote{}
	for _, n := range releaseNotes {
		notes[n.Version] = n
	}
	var out []ReleaseEntry
	for _, r := range feedReleases(sc) {
		n, ok := notes[r.Version]
		if !ok {
			n = releaseNote{Version: r.Version, Headline: "OpenVAPT " + r.Version}
		}
		delete(notes, r.Version)
		out = append(out, ReleaseEntry{releaseNote: n, Released: true, Date: r.Date, Channel: channels.InfoFor(r.Channel).Name,
			URL: repoURL + "/releases/tag/" + r.Version, Details: details(r.Version)})
	}
	// "- " or "### " means real entries; an empty section holds one sentence.
	if next := "\n" + sections["Unreleased"]; strings.Contains(next, "\n- ") {
		n := releaseNote{Headline: "In Development"}
		for _, c := range releaseNotes {
			if _, open := notes[c.Version]; open {
				n = c
				break
			}
		}
		out = append([]ReleaseEntry{{releaseNote: n, Details: details("Unreleased")}}, out...)
	}
	return out
}

func whatsNew(sc siteChannels) []ReleaseEntry {
	b, err := os.ReadFile("CHANGELOG.md")
	must(err)
	return releaseEntries(sc, string(b))
}
