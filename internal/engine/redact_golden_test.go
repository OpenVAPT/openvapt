package engine

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/redact"
	"github.com/openvapt/openvapt/internal/sys"
)

var (
	onlyMarker = regexp.MustCompile(`^\s*\[REDACTED[^\]]*\]\s*$`)
	// passTarget is a web server directive that names where requests go.
	passTarget = regexp.MustCompile(`(?i)\b((?:proxy|fastcgi|uwsgi|scgi|grpc)_pass|ProxyPass(?:Match|Reverse)?)[ \t]+\S+`)
)

// Redaction must not eat the finding. Every check runs on both labs through
// the engine exactly as a scan runs it, and each raw result is compared with
// what the report would carry: no target or message may be reduced to a bare
// marker, and a proxy_pass, fastcgi_pass or ProxyPass line keeps its target.
// The number of redactions per check is logged, so a rule that starts to mask
// ordinary evidence shows up as a jump in this list.
func TestLabResultsSurviveRedaction(t *testing.T) {
	for name, mk := range map[string]func() *sys.Fake{"vulnerable": lab.Vulnerable, "hardened": lab.Hardened} {
		t.Run(name, func(t *testing.T) {
			byID := map[string][]check.Result{}
			for _, f := range Run(context.Background(), mk(), Options{}).Findings {
				byID[f.ID] = f.Results
			}
			counts := map[string]int{}
			total := 0
			for _, c := range check.All() {
				raw := c.Run(context.Background(), mk())
				got := byID[c.ID]
				for _, r := range got {
					if onlyMarker.MatchString(r.Target) {
						t.Errorf("%s: the whole target was redacted: %q", c.ID, r.Target)
					}
					if onlyMarker.MatchString(r.Message) {
						t.Errorf("%s: the whole message was redacted: %q", c.ID, r.Message)
					}
				}
				see := func(kind, in string) {
					out := redact.String(in)
					if n := strings.Count(out, "[REDACTED"); n > 0 {
						counts[c.ID] += n
						total += n
						if testing.Verbose() {
							t.Logf("%s %s: %q -> %q", c.ID, kind, in, out)
						}
					}
					for _, m := range passTarget.FindAllString(in, -1) {
						if strings.Contains(m, "@") {
							continue // credentials inside the URL are masked, by design
						}
						if cut := len(out) - len(" [truncated]"); !strings.Contains(out, m) && !(strings.HasSuffix(out, " [truncated]") && strings.Index(in, m)+len(m) > cut) {
							t.Errorf("%s: %s lost its directive target %q: %q -> %q", c.ID, kind, m, in, out)
						}
					}
				}
				for _, r := range raw {
					see("target", r.Target)
					see("message", r.Message)
					for _, e := range r.Evidence {
						see("evidence", e)
					}
				}
			}
			ids := make([]string, 0, len(counts))
			for id := range counts {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			var b strings.Builder
			for _, id := range ids {
				fmt.Fprintf(&b, " %s=%d", id, counts[id])
			}
			t.Logf("%s lab: %d redaction(s) in %d of %d checks:%s", name, total, len(ids), len(check.All()), b.String())
		})
	}
}
