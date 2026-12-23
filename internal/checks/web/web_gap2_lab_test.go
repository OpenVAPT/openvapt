package web

import (
	"context"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/lab"
)

// Every new or widened rule fires on the vulnerable lab for the reason it was
// written for, and passes on the hardened lab.
func TestGap2LabPair(t *testing.T) {
	for id, want := range map[string][]string{
		"WEB-NGX-014": {"not followed by deny all", "return 200"},
		"WEB-NGX-015": {"$1 from"},
		"WEB-NGX-016": {"$http_host"},
		"WEB-NGX-017": {"access_log off", "file named off"},
		"WEB-NGX-018": {"default_server", "public DNS server"},
		"WEB-APA-012": {"$arg_host supplies"},
		"WEB-APA-013": {"/etc/apache2/sites-enabled/shop.conf"},
		"WEB-TLS-002": {"script http://", "form http://"},
		"WEB-SEC-002": {"static.example.org"},
		"WEB-SEC-003": {"polyfill.io"},
		"WEB-PHP-001": {"home page shows a PHP Warning"},
		"WEB-DOC-001": {".git-credentials", "terraform.tfstate"},
		"WEB-DOC-003": {"auth.json", "installer.php"},
		"WEB-HDR-005": {"no-referrer-when-downgrade"},
		"WEB-HDR-007": {"X-Debug-Token", "10.0.0.12"},
	} {
		c := check.Get(id)
		var ev strings.Builder
		for _, r := range c.Run(context.Background(), lab.Vulnerable()) {
			if r.Status == check.Fail {
				ev.WriteString(strings.Join(r.Evidence, "\n") + "\n")
			}
		}
		for _, w := range want {
			if !strings.Contains(ev.String(), w) {
				t.Errorf("%s on the vulnerable lab: no %q in\n%s", id, w, ev.String())
			}
		}
		rs := c.Run(context.Background(), lab.Hardened())
		if got := worst(rs); got != check.Pass {
			t.Errorf("%s on the hardened lab: want pass, got %s %+v", id, got, rs)
		}
		for _, s := range []string{c.Title, c.Summary, c.Rationale, c.Detection, c.Fix, c.Verify} {
			if strings.ContainsAny(s, "\u2013\u2014") || strings.Contains(s, "--") {
				t.Errorf("%s text contains a long dash or double hyphen", id)
			}
		}
	}
}
