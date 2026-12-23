// Command channel runs OpenVAPT's release gate. It is used by the promote
// workflow (.github/workflows/promote.yml) and can be run locally to see
// where the next release stands:
//
//	go run ./cmd/channel status
//	go run ./cmd/channel head
//	go run ./cmd/channel plan    --head <sha>
//	go run ./cmd/channel notes
//	go run ./cmd/channel promote stable --commit <sha> --ci-green --lab-pass --installer-e2e --signed
//
// head prints the newest commit that changed a build file: a commit that only
// records a release or a legal review (release/, CITATION.cff, CHANGELOG.md)
// is never a new build. plan says whether that commit may be released,
// assuming it will pass verification; the legal review must already name it.
// The workflow then verifies that exact commit, publishes it and calls
// promote with the real evidence; promote evaluates every gate again and
// refuses if any fails. notes prints the CHANGELOG.md [Unreleased] section as
// release notes.
package main

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/channels"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	state := fs.String("state", "release/channels.json", "channel state file")
	legal := fs.String("legal", "release/legal-review.json", "AI legal review record")
	text := fs.String("text", "release/channels.txt", "plain channel list for the installer")
	citation := fs.String("citation", "CITATION.cff", "citation file whose version follows the most advanced release")
	changelog := fs.String("changelog", "CHANGELOG.md", "changelog whose [Unreleased] section becomes the released version's section")
	head := fs.String("head", "", "commit at the tip of main (plan)")
	commit := fs.String("commit", "", "commit that was verified (promote)")
	ci := fs.Bool("ci-green", false, "CI passed on the commit")
	lab := fs.Bool("lab-pass", false, "lab tests passed on the commit")
	inst := fs.Bool("installer-e2e", false, "installer end-to-end test passed")
	signed := fs.Bool("signed", false, "this version's published files carry verified signatures, provenance and an SBOM")
	today := fs.String("today", "", "override today's date (YYYY-MM-DD), for tests")
	run := fs.String("run", "", "link to the workflow run that produced the evidence")
	expect := fs.String("version", "", "the version the plan published; promote refuses if it would record another")

	var target string
	if cmd == "promote" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	s, err := channels.Load(*state)
	must(err)
	now := time.Now().UTC()
	if *today != "" {
		now, err = time.Parse("2006-01-02", *today)
		must(err)
	}
	lr, lerr := channels.LoadLegal(*legal)
	evidence := func(commit string, ci, lab, inst, signed bool) channels.Evidence {
		return channels.Evidence{Commit: commit, CIGreen: ci, LabPass: lab, InstallerE2E: inst, Signed: signed, Legal: lr, LegalErr: lerr, Now: now,
			Document: func(p string) ([]byte, error) { return gitFile(".", commit, p) }}
	}

	switch cmd {
	case "head":
		h, err := gitHead(".")
		must(err)
		output("head", h)
		return
	case "notes":
		b, err := os.ReadFile(*changelog) // #nosec G304 -- fixed repository file chosen by the operator
		must(err)
		fmt.Println(releaseNotes(string(b)))
		return
	case "status":
		fmt.Printf("Next release: %s\n", s.Next)
		for _, c := range channels.Order {
			info := channels.InfoFor(c)
			if r, ok := s.Current[c]; ok {
				fmt.Printf("%-18s %-16s %s  %s\n", info.Name, r.Version, r.Date, r.Commit[:min(12, len(r.Commit))])
			} else if !channels.Retired(c) {
				fmt.Printf("%-18s %s\n", info.Name, "not released yet")
			}
		}
	case "plan":
		ok, checks := channels.Gate(s, evidence(*head, true, true, true, true))
		fmt.Fprintf(os.Stderr, "%s: %v\n", s.Next, summary(checks))
		if !ok {
			output("target", "")
			fmt.Fprintln(os.Stderr, "Nothing is ready for release.")
			return
		}
		output("target", string(channels.Stable))
		output("commit", *head)
		output("version", s.Next)
	case "promote":
		if target != string(channels.Stable) {
			die("only stable releases exist, got %q", target)
		}
		if !commitRe.MatchString(*commit) {
			die("--commit must be the full 40-character commit that was verified")
		}
		if *expect != "" && s.Next != *expect {
			die("the record would be %s but the plan published %s; nothing was recorded", s.Next, *expect)
		}
		if *run != "" && !runRe.MatchString(*run) {
			die("--run must link to a GitHub Actions run")
		}
		e := evidence(*commit, *ci, *lab, *inst, *signed)
		e.Run = *run
		ok, checks := channels.Gate(s, e)
		for _, x := range checks {
			mark := "PASS"
			if !x.Passed {
				mark = "FAIL"
			}
			fmt.Printf("%s  %s: %s\n", mark, x.Name, x.Detail)
		}
		if !ok {
			die("the gate for %s failed; nothing was recorded", s.Next)
		}
		r := s.Promote(e, checks)
		must(s.Save(*state))
		must(os.WriteFile(*text, []byte(s.Text()), 0o644)) // #nosec G306 -- public release list
		must(updateCitation(*citation, s))
		note := "No changelog entry was written for this build (commit " + r.Commit[:min(12, len(r.Commit))] + ")."
		must(updateChangelog(*changelog, r.Version, r.Date, note))
		fmt.Printf("Released %s as Stable (%s)\n", r.Commit, r.Version)
	default:
		usage()
	}
}

// updateCitation points CITATION.cff at the most advanced current release
// (stable, then rc, beta, alpha), so academic citations name a real version.
// internal/sources tests enforce the same rule.
func updateCitation(path string, s *channels.State) error {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed repository file chosen by the operator
	if err != nil {
		return err
	}
	for _, c := range []channels.Channel{channels.Stable, channels.RC, channels.Beta, channels.Alpha} {
		r, ok := s.Current[c]
		if !ok {
			continue
		}
		if !citationVersion.Match(b) {
			return fmt.Errorf("%s has no version: line to update", path)
		}
		if !citationDate.Match(b) {
			return fmt.Errorf("%s has no date-released: line to update", path)
		}
		out := citationVersion.ReplaceAllString(string(b), `version: "`+strings.TrimPrefix(r.Version, "v")+`"`)
		out = citationDate.ReplaceAllString(out, `date-released: "`+r.Date+`"`)
		return os.WriteFile(path, []byte(out), 0o644) // #nosec G306 -- public citation file
	}
	return nil
}

var (
	citationVersion = regexp.MustCompile(`(?m)^version: "[^"]*"`)
	citationDate    = regexp.MustCompile(`(?m)^date-released: "[^"]*"`)
)

func summary(cs []channels.Check) string {
	var failed []string
	for _, c := range cs {
		if !c.Passed {
			failed = append(failed, c.Name+" ("+c.Detail+")")
		}
	}
	if len(failed) == 0 {
		return "ready"
	}
	return "blocked by " + strings.Join(failed, "; ")
}

var (
	commitRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	runRe     = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/actions/runs/[0-9]+$`)
	safeValue = regexp.MustCompile(`^[A-Za-z0-9.\-]*$`)
)

// output prints key=value and appends it to $GITHUB_OUTPUT when set. Values
// are restricted to versions, channel names and commit hashes, so nothing
// read from the repository can inject extra workflow outputs.
func output(k, v string) {
	if !safeValue.MatchString(v) {
		die("refusing unsafe output %s=%q", k, v)
	}
	fmt.Printf("%s=%s\n", k, v)
	if p := os.Getenv("GITHUB_OUTPUT"); p != "" {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- path provided by GitHub Actions
		must(err)
		defer f.Close()
		_, err = fmt.Fprintf(f, "%s=%s\n", k, v)
		must(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: channel status | head | notes | plan --head <sha> | promote stable --commit <sha> [evidence flags]")
	os.Exit(2)
}

func must(err error) {
	if err != nil {
		die("%v", err)
	}
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "channel: "+f+"\n", a...)
	os.Exit(1)
}
