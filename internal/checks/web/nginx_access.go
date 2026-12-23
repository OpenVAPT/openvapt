package web

import (
	"context"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// WEB-NGX-014: allow and deny lists that look like a restriction and are
// none. Detection only: the configuration files are read, nothing is
// requested or changed.

var refNginxAccess = check.Ref{Title: "nginx documentation, ngx_http_access_module", URL: "https://nginx.org/en/docs/http/ngx_http_access_module.html"}

// ngxIsAll reports whether an allow or deny value covers every client of an
// address family.
func ngxIsAll(v string) bool {
	return strings.EqualFold(v, "all") || v == "0.0.0.0/0" || v == "::/0"
}

// ngxAccessRules returns the allow and deny lines written directly in b, in
// order. nginx inherits them as one list, and only when a level has none.
func ngxAccessRules(b *ngxNode) []*ngxNode {
	var out []*ngxNode
	for _, c := range b.Children {
		if !c.Block && (c.Name == "allow" || c.Name == "deny") {
			out = append(out, c)
		}
	}
	return out
}

// ngxAccessList returns the allow and deny list in effect inside b.
func ngxAccessList(b *ngxNode) []*ngxNode {
	for ; b != nil; b = b.Parent {
		if r := ngxAccessRules(b); len(r) > 0 {
			return r
		}
	}
	return nil
}

func ngxDeniesAll(rules []*ngxNode) bool {
	for _, r := range rules {
		if r.Name == "deny" && ngxIsAll(r.arg(0)) {
			return true
		}
	}
	return false
}

// ngxAuthDirective reports a directive that asks the client to authenticate:
// auth_basic, auth_request, auth_jwt, the auth directives of other modules,
// or Lua code in the access phase.
func ngxAuthDirective(n *ngxNode) bool {
	switch n.Name {
	case "auth_basic_user_file", "auth_delay", "auth_request_set", "auth_http":
		return false
	}
	return strings.HasPrefix(n.Name, "auth_") && !strings.EqualFold(n.arg(0), "off") || strings.HasPrefix(n.Name, "access_by_lua")
}

// ngxAuthenticated reports whether authentication is in effect at b. A
// level that turns a directive off hides the same directive further up.
func ngxAuthenticated(b *ngxNode) bool {
	hidden := map[string]bool{}
	for ; b != nil; b = b.Parent {
		for _, c := range b.Children {
			if hidden[c.Name] {
				continue
			}
			if ngxAuthDirective(c) {
				return true
			}
			if strings.HasPrefix(c.Name, "auth_") && strings.EqualFold(c.arg(0), "off") {
				hidden[c.Name] = true
			}
		}
	}
	return false
}

// ngxUnder reports whether n sits inside a block named name.
func ngxUnder(n *ngxNode, name string) bool {
	for b := n.Parent; b != nil; b = b.Parent {
		if b.Name == name {
			return true
		}
	}
	return false
}

// ngxServerOf returns the server block that holds n (or n itself), or nil.
func ngxServerOf(n *ngxNode) *ngxNode {
	for ; n != nil; n = n.Parent {
		if n.Name == "server" && n.Block {
			return n
		}
	}
	return nil
}

// ngxLocalServer reports a server block that listens only on loopback
// addresses or Unix sockets, which no other machine can reach.
func ngxLocalServer(srv *ngxNode) bool {
	if srv == nil {
		return false
	}
	listens := srv.own("listen")
	for _, l := range listens {
		if a := strings.ToLower(l.arg(0)); !strings.HasPrefix(a, "unix:") && !listenLoopback(a) {
			return false
		}
	}
	return len(listens) > 0
}

// ngxOpenAllowList reports an access list whose last line allows named
// addresses while nothing in the list denies everybody else: a client that
// matches no line is let in, so that allow line changes nothing. A list that
// ends in a deny line, or in allow all, is a block list and is left alone.
func ngxOpenAllowList(b *ngxNode) bool {
	rules := ngxAccessRules(b)
	if len(rules) == 0 || ngxDeniesAll(rules) {
		return false
	}
	last := rules[len(rules)-1]
	if last.Name != "allow" || ngxIsAll(last.arg(0)) {
		return false
	}
	if ngxAuthenticated(b) {
		return false
	}
	guarded := false // a block below adds the password the list goes with
	b.walk(func(n *ngxNode) { guarded = guarded || ngxAuthDirective(n) })
	return !guarded
}

// ngxPublicReturn returns the return directive of b that answers every
// client with content although b carries allow or deny lines. A refusal
// (4xx, 5xx) discloses nothing, and neither does sending the same request
// on to https.
func ngxPublicReturn(b *ngxNode) *ngxNode {
	limited := false
	for _, r := range ngxAccessRules(b) {
		limited = limited || r.Name == "deny" || !ngxIsAll(r.arg(0))
	}
	if !limited {
		return nil
	}
	for _, r := range b.own("return") {
		code, target := r.arg(0), r.arg(1)
		if len(r.Args) == 1 && !sys.ValidPort(code) {
			code, target = "302", r.arg(0)
		}
		switch {
		case strings.HasPrefix(code, "2"):
			return r
		case strings.HasPrefix(code, "3") && !(strings.HasPrefix(target, "https://") && strings.HasSuffix(target, "$request_uri")):
			return r
		}
	}
	return nil
}

func init() {
	check.Register(&check.Check{
		ID:        "WEB-NGX-014",
		Title:     "nginx Access Rules That Do Not Restrict Anyone",
		Domain:    check.DomainWeb,
		Severity:  check.Medium,
		Category:  check.CatAccess,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		Summary:   "An nginx block lists allowed addresses without deny all, or answers with return in the same block as its allow and deny lines, so every client is let in.",
		Rationale: "nginx checks allow and deny lines in order and lets a client in when none of them matches. A list of allow lines without a closing deny all therefore restricts nobody, although it reads as if it did. A return directive has a similar effect: it runs in the rewrite phase, before the access phase in which allow and deny are checked, so the answer is sent to everyone. Admin pages, status pages and internal tools are then open while their owner believes they are limited.",
		Detection: "Parses the nginx configuration into its block tree and judges every http, server, location and limit_except block, and stream blocks, that has allow or deny lines of its own (a block with none inherits the whole list of the level above, which is judged there). Fails when the list ends with an allow for named addresses and holds no deny all (deny 0.0.0.0/0 and deny ::/0 count as deny all), unless authentication is in effect in that block or set in a block below it: auth_basic, auth_request, auth_jwt, another auth directive, or access_by_lua code. Fails too when the same block has a return that answers with status 2xx, or with a redirect other than one to https:// that keeps $request_uri. A return with a 4xx or 5xx status passes, and so does a list that ends with a deny line or allow all, which is a block list. Server blocks that listen only on loopback addresses or Unix sockets are left out. Restrictions made with map, geo or if are not judged. No request is sent.",
		Fix:       "End each list of allowed addresses with  deny all; . Where a restricted block only sends a fixed answer, serve that answer from a file, or limit it with a geo variable that is tested before the return. Then run nginx -t and reload.",
		Verify:    "nginx -T | grep -nE '^[[:space:]]*(allow|deny|return) '  shows a deny all after every group of allow lines. Then request the page from an address outside the list: it should answer 403.",
		Refs:      []check.Ref{refNginxAccess, {Title: "nginx development guide, HTTP request phases", URL: "https://nginx.org/en/docs/dev/development_guide.html#http_phases"}},
		Standards: check.Standards{CWE: []string{"CWE-863"}, OWASP: []string{"A01:2025", "A02:2025"}, ASVS: []string{"8.2.1"}, WSTG: []string{"WSTG-ATHZ-02"}, NIST: []string{"AC-3", "CM-6"}, CISTopic: "Web server address based access control"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			unsure := false
			out := runNginxTree(ctx, s, "nginx allow and deny lines do not restrict who gets in", "Every list of allowed addresses ends with deny all, and no return answers ahead of its access rules", func(c serverConf) (bad, notes []string) {
				c.tree.walk(func(b *ngxNode) {
					if !b.Block || ngxUnder(b, "rtmp") || ngxLocalServer(ngxServerOf(b)) {
						return
					}
					if ngxOpenAllowList(b) {
						r := ngxAccessRules(b)
						if (!c.Complete || c.Outside) && len(b.find("include")) > 0 {
							unsure = true // deny all may stand in the part that was not read
							return
						}
						bad = append(bad, ngxLabel(b)+": "+r[len(r)-1].raw()+" is not followed by deny all")
					}
					if r := ngxPublicReturn(b); r != nil {
						bad = append(bad, ngxLabel(b)+": return "+r.arg(0)+" answers before the allow and deny lines are checked")
					}
				})
				return bad, nil
			})
			if unsure && out[0].Status == check.Pass {
				return []check.Result{check.IncompleteR(out[0].Target, "A list of allowed addresses has no deny all in the files that were read, but its block includes a file that was not read")}
			}
			return out
		},
	})
}
