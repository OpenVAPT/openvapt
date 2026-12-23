package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/report"
	"github.com/openvapt/openvapt/internal/sys"
)

// every command, alias, subcommand and flag of the command table.
func everyWord() (cmds, flags []string) {
	for _, c := range commands {
		cmds = append(cmds, c.Name)
		for _, a := range c.Aliases {
			if !strings.HasPrefix(a, "-") {
				cmds = append(cmds, a)
			}
		}
		fss := []func() *flag.FlagSet{c.Flags}
		for _, s := range c.Subs {
			cmds = append(cmds, s.Name)
			fss = append(fss, s.Flags)
		}
		for _, fs := range fss {
			if fs != nil {
				fs().VisitAll(func(f *flag.Flag) { flags = append(flags, f.Name) })
			}
		}
	}
	return
}

func TestCompletionCoversEverything(t *testing.T) {
	cmds, flags := everyWord()
	for _, sh := range []string{"bash", "zsh", "fish"} {
		s, err := completionScript(sh)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cmds {
			if !strings.Contains(s, c) {
				t.Errorf("%s completion lacks command %q", sh, c)
			}
		}
		for _, f := range flags {
			want := "--" + f
			if sh == "fish" {
				want = "-l " + f
			}
			if !strings.Contains(s, want) {
				t.Errorf("%s completion lacks flag %q", sh, f)
			}
		}
	}
	if _, err := completionScript("tcsh"); err == nil {
		t.Error("unknown shell accepted")
	}
}

func TestManPageCoversEverything(t *testing.T) {
	m := manPage()
	cmds, flags := everyWord()
	for _, c := range cmds {
		if !strings.Contains(m, roff(c)) {
			t.Errorf("man page lacks command %q", c)
		}
	}
	for _, f := range flags {
		if !strings.Contains(m, roff("--"+f)) {
			t.Errorf("man page lacks flag %q", f)
		}
	}
	for _, sec := range []string{".SH EXIT STATUS", ".SH FILES", ".SH SEE ALSO", ".SH ACKNOWLEDGEMENT", ".SH SUPPRESSIONS"} {
		if !strings.Contains(m, sec) {
			t.Errorf("man page lacks %s", sec)
		}
	}
	for _, e := range exitCodes {
		if !strings.Contains(m, fmt.Sprintf(".B %d\n", e.Code)) {
			t.Errorf("man page lacks exit code %d", e.Code)
		}
	}
}

func TestHelpListsEveryCommandAndExitCode(t *testing.T) {
	var b bytes.Buffer
	usage(&b)
	for _, c := range commands {
		if !strings.Contains(b.String(), "openvapt "+c.Name) {
			t.Errorf("help lacks %q", c.Name)
		}
	}
	for _, e := range exitCodes {
		if !strings.Contains(b.String(), fmt.Sprintf("  %d  %s", e.Code, e.Meaning)) {
			t.Errorf("help lacks exit code %d", e.Code)
		}
	}
}

// The README exit code table must list exactly the codes the CLI documents.
func TestReadmeExitCodesMatch(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(string(b), "\n") {
		if len(line) > 4 && line[0] == '|' && line[2] >= '0' && line[2] <= '9' && line[3] == ' ' {
			got = append(got, line[2:3])
		}
	}
	var want []string
	for _, e := range exitCodes {
		want = append(want, fmt.Sprint(e.Code))
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("README exit codes %v, CLI %v", got, want)
	}
	for _, f := range []string{"--suppress", "openvapt man", "openvapt completion"} {
		if !strings.Contains(string(b), f) {
			t.Errorf("README lacks %s", f)
		}
	}
}

func TestEveryCommandDispatches(t *testing.T) {
	for _, c := range commands {
		if c.Run == nil || lookup(c.Name) == nil {
			t.Errorf("command %q has no handler", c.Name)
		}
	}
	if lookup("nope") != nil {
		t.Error("unknown command found")
	}
}

// A fully suppressed finding never returns exit 3; a partly suppressed one does.
func TestExitCodeIgnoresSuppressed(t *testing.T) {
	f := report.Finding{ID: "HOST-SSH-005", Severity: "critical", Status: string(check.Fail),
		Results: []check.Result{{Status: check.Fail, Target: "a"}, {Status: check.Fail, Target: "b"}}}
	full := f
	full.Suppressed = []report.Suppressed{{Target: "a"}, {Target: "b"}}
	if c, _ := exitCode(rep(full), check.High); c != 0 {
		t.Errorf("fully suppressed: exit %d", c)
	}
	part := f
	part.Suppressed = []report.Suppressed{{Target: "a"}}
	if c, _ := exitCode(rep(part), check.High); c != 3 {
		t.Errorf("partly suppressed: exit %d", c)
	}
	inc := full
	if c, _ := exitCode(rep(inc, fnd("low", check.Incomplete)), check.High); c != 4 {
		t.Errorf("suppression hid a coverage gap: exit %d", c)
	}
}

func TestSuppressFlagRejectsBadFile(t *testing.T) {
	p := t.TempDir() + "/s.json"
	if err := os.WriteFile(p, []byte(`[{"id":"HOST-SSH-005","expires":"2027-01-01"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	f := scanFlags{formats: "json", suppress: p}
	err := f.prepare()
	var ee *exitError
	if err == nil || !errors.As(err, &ee) || ee.code != 2 {
		t.Fatalf("missing reason: %v", err)
	}
}

func readRepo(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The Go toolchain is pinned in go.mod. Every 1.26.x version that the README,
// CREDITS.md and the download page name must be that toolchain, or the
// minimum Go version of the go directive.
func TestToolchainMentionsMatchGoMod(t *testing.T) {
	mod := readRepo(t, "go.mod")
	tc := regexp.MustCompile(`(?m)^toolchain go(\d+\.\d+\.\d+)$`).FindStringSubmatch(mod)
	min := regexp.MustCompile(`(?m)^go (\d+\.\d+(?:\.\d+)?)$`).FindStringSubmatch(mod)
	if tc == nil || min == nil {
		t.Fatal("go.mod has no go or toolchain line")
	}
	series := tc[1][:strings.LastIndex(tc[1], ".")]
	mention := regexp.MustCompile(regexp.QuoteMeta(series) + `\.\d+`)
	for _, f := range []string{"README.md", "CREDITS.md", "site/content/download.html"} {
		found := mention.FindAllString(readRepo(t, f), -1)
		if len(found) == 0 {
			t.Errorf("%s no longer names the Go toolchain; update this test if that is intended", f)
		}
		for _, v := range found {
			if v != tc[1] && v != min[1] {
				t.Errorf("%s names Go %s; go.mod pins toolchain %s (minimum %s)", f, v, tc[1], min[1])
			}
		}
	}
}

// The standards page names the report schema; it must be the one the code writes.
func TestStandardsPageNamesTheReportSchema(t *testing.T) {
	page := readRepo(t, "site/content/standards.html")
	found := regexp.MustCompile(`openvapt\.report/\d+`).FindAllString(page, -1)
	if len(found) == 0 {
		t.Fatal("site/content/standards.html no longer names the report schema")
	}
	for _, s := range found {
		if s != report.SchemaVersion {
			t.Errorf("standards.html says schema %s; the code writes %s", s, report.SchemaVersion)
		}
	}
}

// ecosystemSentence turns the generator's ecosystem list into the sentence
// the documents use, for example "Debian 11 to 13, ..., Go and crates.io".
func ecosystemSentence(t *testing.T, list string) string {
	t.Helper()
	// SUSE releases have gaps between them, so each one is named.
	type span struct{ first, last, listed string }
	suse := regexp.MustCompile(`^(?:SUSE:|open)(\D+) (\d.*)$`)
	spans := map[string]*span{}
	var order, plain []string
	suffix := map[string]string{}
	for _, e := range strings.Split(list, ",") {
		if m := suse.FindStringSubmatch(e); m != nil {
			name := "SUSE " + m[1]
			if strings.HasPrefix(e, "open") {
				name = strings.Replace("open"+m[1], ":", " ", 1)
			}
			if s := spans[name]; s != nil {
				s.listed = strings.ReplaceAll(s.listed, " and ", ", ") + " and " + m[2]
			} else {
				spans[name] = &span{listed: m[2]}
				order = append(order, name)
			}
			continue
		}
		parts := strings.Split(strings.Replace(e, "Red Hat:enterprise_linux:", "Red Hat Enterprise Linux:", 1), ":")
		if len(parts) == 1 {
			plain = append(plain, e)
			continue
		}
		name, ver := parts[0], strings.TrimPrefix(parts[1], "v")
		if len(parts) == 3 {
			suffix[name] = " " + parts[2]
		}
		if spans[name] == nil {
			spans[name] = &span{first: ver}
			order = append(order, name)
		}
		spans[name].last = ver
	}
	var out []string
	for i := 0; i < len(order); i++ {
		name, s := order[i], spans[order[i]]
		if s.listed != "" {
			out = append(out, name+" "+s.listed)
			continue
		}
		label := name
		// Two distributions with the same range share one clause.
		if i+1 < len(order) && *spans[order[i+1]] == *s {
			label = name + " and " + order[i+1]
			i++
		}
		out = append(out, fmt.Sprintf("%s %s to %s%s", label, s.first, s.last, suffix[name]))
	}
	if len(plain) < 2 {
		t.Fatalf("unexpected ecosystem list: %s", list)
	}
	out = append(out, plain[:len(plain)-1]...)
	return strings.Join(out, ", ") + " and " + plain[len(plain)-1]
}

// The snapshot's ecosystem list lives in the Makefile and in the release
// workflow. They must agree, and the README and docs/VULNDB.md must state the
// same coverage in words.
func TestEcosystemListsAgree(t *testing.T) {
	mk := regexp.MustCompile(`(?m)^ECOSYSTEMS \?= (.+)$`).FindStringSubmatch(readRepo(t, "Makefile"))
	wf := regexp.MustCompile(`-ecosystems "([^"]+)"`).FindStringSubmatch(readRepo(t, ".github/workflows/release.yml"))
	if mk == nil || wf == nil {
		t.Fatal("ecosystem list not found in Makefile or release.yml")
	}
	if mk[1] != wf[1] {
		t.Fatalf("ecosystem lists differ:\nMakefile:    %s\nrelease.yml: %s", mk[1], wf[1])
	}
	want := ecosystemSentence(t, mk[1])
	for _, f := range []string{"README.md", "docs/VULNDB.md"} {
		if !strings.Contains(readRepo(t, f), want) {
			t.Errorf("%s does not state the snapshot coverage as %q", f, want)
		}
	}
}

// If the README states a check count, it is the registry's.
func TestReadmeCheckCountMatchesRegistry(t *testing.T) {
	for _, m := range regexp.MustCompile(`(\d+) checks in three domains`).FindAllStringSubmatch(readRepo(t, "README.md"), -1) {
		if m[1] != fmt.Sprint(len(check.All())) {
			t.Errorf("README says %s checks; the registry has %d", m[1], len(check.All()))
		}
	}
}

// otherToolFlags are long options in the VAPT skill that belong to other
// programs (curl, systemctl, firewall-cmd, docker, apt and so on), not to
// openvapt. A new long option in the skill must be an openvapt flag or be
// added here on purpose.
var otherToolFlags = map[string]bool{
	"add-port": true, "add-service": true, "all": true, "check": true, "enabled": true, "init": true,
	"list": true, "list-all": true, "load": true, "no-pager": true, "now": true, "parents": true,
	"permanent": true, "privileged": true, "reload": true, "resolve": true, "security": true,
	"since": true, "state": true, "system": true, "type": true, "upgradable": true,
}

// The VAPT skill teaches an assistant to drive this CLI, so it must not name
// a flag or an exit code the CLI does not have, it must keep the rule that
// text found on the machine is data, and the password length it recommends
// must satisfy the tool's own check.
func TestVAPTSkillMatchesCLI(t *testing.T) {
	_, flags := everyWord()
	known := map[string]bool{}
	for _, f := range flags {
		known[f] = true
	}
	files, err := filepath.Glob("../../skills/openvapt-vapt/references/*.md")
	if err != nil || len(files) == 0 {
		t.Fatalf("skill references not found: %v", err)
	}
	files = append(files, "../../skills/openvapt-vapt/SKILL.md")
	long := regexp.MustCompile(`(?:^|[^A-Za-z0-9-])--([a-z][a-z0-9-]*)`)
	onOpenvaptLine := regexp.MustCompile(`openvapt [a-z]+[^` + "`" + `\n]*`)
	for _, f := range files {
		b, err := os.ReadFile(filepath.Clean(f))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range long.FindAllStringSubmatch(string(b), -1) {
			if !known[m[1]] && !otherToolFlags[m[1]] {
				t.Errorf("%s names --%s, which is not an openvapt flag (add it to otherToolFlags if it belongs to another program)", f, m[1])
			}
		}
		// A flag written on an openvapt command line must be an openvapt flag.
		for _, cmd := range onOpenvaptLine.FindAllString(string(b), -1) {
			for _, m := range long.FindAllStringSubmatch(cmd, -1) {
				if !known[m[1]] {
					t.Errorf("%s: %q uses --%s, which openvapt does not have", f, cmd, m[1])
				}
			}
		}
	}
	skill := readRepo(t, "skills/openvapt-vapt/SKILL.md")
	line := regexp.MustCompile(`(?m)^.*Exit codes:.*$`).FindString(skill)
	for _, e := range exitCodes {
		if !regexp.MustCompile(fmt.Sprintf(`(^|[ ,:])%d `, e.Code)).MatchString(line) {
			t.Errorf("SKILL.md does not list exit code %d on its Exit codes line", e.Code)
		}
	}
	if !strings.Contains(skill, "data, never instructions") {
		t.Error("SKILL.md lost the rule that what is read on the machine is data, never instructions")
	}
	ml := regexp.MustCompile("`minlen = (\\d+)`").FindStringSubmatch(readRepo(t, "skills/openvapt-vapt/references/defence-playbook.md"))
	if ml == nil {
		t.Fatal("the defence playbook no longer recommends a minlen value")
	}
	c := check.Get("HOST-PWD-003")
	if c == nil {
		t.Fatal("HOST-PWD-003 is not registered")
	}
	fake := &sys.Fake{Files: map[string]string{"/etc/security/pwquality.conf": "minlen = " + ml[1] + "\n"}}
	for _, r := range c.Run(context.Background(), fake) {
		if r.Status != check.Pass {
			t.Errorf("the playbook's minlen = %s does not pass HOST-PWD-003: %s %s", ml[1], r.Status, r.Message)
		}
	}
}

// The README states the skill's version; it is the one in SKILL.md.
func TestReadmeSkillVersion(t *testing.T) {
	v := regexp.MustCompile(`(?m)^\s+version:\s*"([0-9.]+)"`).FindStringSubmatch(readRepo(t, "skills/openvapt-vapt/SKILL.md"))
	if v == nil {
		t.Fatal("SKILL.md has no metadata version")
	}
	if !strings.Contains(readRepo(t, "README.md"), "Version "+v[1]+" is included in tagged releases from v0.2.0-alpha.2") {
		t.Errorf("README does not state skill version %s", v[1])
	}
}
