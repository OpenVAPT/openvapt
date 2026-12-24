package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	_ "github.com/openvapt/openvapt/internal/checks/all"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/lab"
)

// notFailingOnVulnerableLab is the complete list of checks that do not fail
// on the vulnerable lab, each with its reason. AGENTS.md 6.4 asks every check
// to fail there; an informational check that cannot is named here, so the
// rule and the code agree and no other check can slip through.
var notFailingOnVulnerableLab = map[string]string{
	"NET-LSN-001": "an inventory of listening services: it reports and never fails",
	"NET-FW-006":  "a firewall exposure map: it reports and never fails",
	// The vulnerable lab runs OpenSSH 7.6 so that the CVE and weak crypto
	// checks have an old server to find. That release has no hybrid key
	// exchange to offer, so this check is skipped there. Its Fail is proved
	// on an OpenSSH 9.6 fixture in internal/checks/host/review_checks_test.go.
	"HOST-SSH-015": "the vulnerable lab's OpenSSH 7.6 predates hybrid key exchange (9.0)",
}

// Every check must fire on the vulnerable lab server...
func TestEveryCheckFiresOnVulnerableLab(t *testing.T) {
	r := Run(context.Background(), lab.Vulnerable(), Options{})
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if notFailingOnVulnerableLab[f.ID] != "" {
			seen[f.ID] = true
			if f.Severity != string(check.Info) {
				t.Errorf("%s is %s: only an informational check may be excused from failing on the vulnerable lab", f.ID, f.Severity)
			}
			if f.Status == string(check.Fail) {
				t.Errorf("%s now fails on the vulnerable lab; remove it from notFailingOnVulnerableLab", f.ID)
			}
			continue
		}
		if f.Status != string(check.Fail) {
			t.Errorf("%s (%s) should FAIL on the vulnerable lab, got %s: %+v", f.ID, f.Title, f.Status, f.Results)
		}
	}
	for id := range notFailingOnVulnerableLab {
		if !seen[id] {
			t.Errorf("%s is in notFailingOnVulnerableLab but is not a registered check", id)
		}
	}
}

// ...and none may fire once the fixes are applied (no false positives).
func TestNoCheckFiresOnHardenedLab(t *testing.T) {
	r := Run(context.Background(), lab.Hardened(), Options{})
	for _, f := range r.Findings {
		if f.Status == string(check.Fail) || f.Status == string(check.Error) {
			t.Errorf("%s (%s) should not fail on the hardened lab, got %s: %+v", f.ID, f.Title, f.Status, f.Results)
		}
	}
}

// These checks have hardened fixtures, so they must reach a real Pass rather
// than Skip on the hardened lab.
func TestHardenedLabPassesNotSkips(t *testing.T) {
	want := map[string]bool{"HOST-DKR-001": true, "NET-FW-002": true, "NET-SVC-003": true, "WEB-CMS-009": true, "NET-AI-001": true, "NET-AI-002": true, "WEB-APA-011": true}
	r := Run(context.Background(), lab.Hardened(), Options{})
	for _, f := range r.Findings {
		if want[f.ID] {
			delete(want, f.ID)
			if f.Status != string(check.Pass) {
				t.Errorf("%s should pass on the hardened lab, got %s: %+v", f.ID, f.Status, f.Results)
			}
		}
	}
	for id := range want {
		t.Errorf("%s was not run", id)
	}
}

func TestEveryCheckIsDocumented(t *testing.T) {
	for _, c := range check.All() {
		if c.Summary == "" || c.Detection == "" || c.Verify == "" || c.CVSS == "" || c.SourceFile == "" {
			t.Errorf("%s is missing documentation fields", c.ID)
		}
	}
	if n := len(check.All()); n < 50 {
		t.Errorf("expected at least 50 checks, have %d", n)
	}
}

func TestSecretsNeverReachTheReport(t *testing.T) {
	r := Run(context.Background(), lab.Vulnerable(), Options{})
	b, _ := r.JSON()
	for _, secret := range []string{"hunter2", "hashedvalue"} {
		if contains(string(b), secret) {
			t.Errorf("secret %q leaked into the report", secret)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestVisible(t *testing.T) {
	if got := visible("a\x1b[2J\u009b\u202eb\n\tc"); got != "a\uFFFD[2J\uFFFD\uFFFDb\n\tc" {
		t.Errorf("%q", got)
	}
}

// A site name with control characters is replaced in the report, and the shared
// list of names stays as it was read.
func TestSiteNamesAreVisible(t *testing.T) {
	f := lab.Hardened()
	f.Files["/etc/nginx/conf.d/odd.conf"] = "server { listen 443 ssl; server_name odd\u202ename.example.test; }"
	r := Run(context.Background(), f, Options{Only: []string{"HOST-OS-001"}})
	if all := strings.Join(r.Scan.Sites, " "); !strings.Contains(all, "odd\uFFFDname") || strings.Contains(all, "\u202e") {
		t.Errorf("%q", all)
	}
	if all := strings.Join(collect.VHosts(f), " "); !strings.Contains(all, "odd\u202ename") {
		t.Errorf("the shared list was changed: %q", all)
	}
}
