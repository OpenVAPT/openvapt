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

// ngxIPv4Only reports a server whose clients can only have IPv4 addresses:
// no listen line names an IPv6 address or a socket, and no header replaces
// the client address.
func ngxIPv4Only(srv *ngxNode) bool {
	if srv == nil {
		return false
	}
	for _, l := range srv.own("listen") {
		if a := strings.ToLower(l.arg(0)); strings.HasPrefix(a, "[") || strings.HasPrefix(a, "unix:") {
			return false
		}
		for _, a := range l.Args {
			if strings.EqualFold(a, "proxy_protocol") {
				return false
			}
		}
	}
	real := false
	srv.walk(func(n *ngxNode) { real = real || n.Name == "set_real_ip_from" })
	return !real && len(srv.effective("set_real_ip_from")) == 0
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

// ngxDeniesAll reports whether the list in effect inside b refuses every
// client it does not name: deny all, or a deny for the whole of IPv4 and one
// for the whole of IPv6. The first alone does for an IPv4 only server.
func ngxDeniesAll(b *ngxNode) bool {
	v4, v6 := false, false
	for _, r := range ngxAccessList(b) {
		if r.Name == "deny" {
			all := strings.EqualFold(r.arg(0), "all")
			v4, v6 = v4 || all || r.arg(0) == "0.0.0.0/0", v6 || all || r.arg(0) == "::/0"
		}
	}
	return v4 && (v6 || ngxIPv4Only(ngxServerOf(b)))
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

// ngxOpenAllowList returns why the access list of b restricts nobody, or "".
// The list allows named addresses while nothing in it denies everybody else:
// a client that matches no line is let in, so the allow lines change nothing.
// A list that ends in another deny line, or in allow all, is a block list and
// is left alone.
func ngxOpenAllowList(b *ngxNode) string {
	rules := ngxAccessRules(b)
	if len(rules) == 0 || ngxDeniesAll(b) || !ngxListReached(b) {
		return ""
	}
	last := rules[len(rules)-1]
	if last.Name == "allow" {
		if ngxIsAll(last.arg(0)) {
			return ""
		}
		return last.raw() + " is not followed by deny all"
	}
	named := false
	for _, r := range rules {
		named = named || r.Name == "allow" && !ngxIsAll(r.arg(0))
	}
	if !named || !ngxIsAll(last.arg(0)) {
		return ""
	}
	return last.raw() + " covers one address family only, so the other one is let in"
}

// ngxListReached reports whether the access list of b decides alone for some
// request. It does not where authentication is in effect, and a location that
// adds a password or a list of its own takes its requests out of the list.
func ngxListReached(b *ngxNode) bool {
	if ngxAuthenticated(b) {
		return false
	}
	below := false // a password somewhere below
	b.walk(func(n *ngxNode) { below = below || ngxAuthDirective(n) })
	if !below {
		return true
	}
	rest := b.Name != "http" && b.Name != "stream" // requests no inner block takes
	for _, c := range b.Children {
		if !c.Block || c.Name != "server" && c.Name != "location" {
			continue
		}
		if p, ok := ngxPrefixLocation(c); ok && p == "/" && b.Name == "server" {
			rest = false
		}
		if len(ngxAccessRules(c)) == 0 && len(c.own("internal")) == 0 && ngxListReached(c) {
			return true
		}
	}
	return rest
}

// ngxPublicReturn returns the return directive of b that sends content to
// every client although an allow or deny list is in effect there. A refusal
// (4xx, 5xx), an answer without a text and robots.txt disclose nothing, and
// neither does a redirect within the site or the same request sent on to
// https.
func ngxPublicReturn(b *ngxNode) *ngxNode {
	limited := false
	for _, r := range ngxAccessList(b) {
		limited = limited || r.Name == "deny" || !ngxIsAll(r.arg(0))
	}
	if !limited || ngxUnder(b, "stream") || b.Name == "location" && b.arg(len(b.Args)-1) == "/robots.txt" {
		return nil
	}
	for _, r := range b.own("return") {
		code, target := r.arg(0), r.arg(1)
		if len(r.Args) == 1 && !sys.ValidPort(code) {
			code, target = "302", r.arg(0)
		}
		switch {
		case strings.HasPrefix(code, "2") && target != "" && code != "204":
			return r
		case strings.HasPrefix(code, "3") && !ngxSameSite(b, target):
			return r
		}
	}
	return nil
}

// ngxSameSite reports whether a redirect target stays on the site of b: a
// path, or an address with the host of the request or a name of the server.
// The same request sent on to https counts too, whatever the host.
func ngxSameSite(b *ngxNode, target string) bool {
	t := strings.ToLower(strings.NewReplacer("{", "", "}", "").Replace(target))
	if strings.HasPrefix(t, "/") || strings.HasPrefix(t, "$request_uri") || strings.HasPrefix(t, "$uri") {
		return !strings.HasPrefix(t, "//")
	}
	if !strings.HasPrefix(t, "http://") && !strings.HasPrefix(t, "https://") && !strings.HasPrefix(t, "$scheme://") {
		return false
	}
	if strings.HasPrefix(t, "https://") && strings.HasSuffix(t, "$request_uri") {
		return true
	}
	host := ngxAuthority(t)
	if i := strings.IndexAny(host, ":?#"); i >= 0 {
		host = host[:i]
	}
	for _, v := range []string{"$request_uri", "$uri"} {
		host = strings.TrimSuffix(host, v)
	}
	if host == "$host" || host == "$http_host" || host == "$server_name" {
		return true
	}
	if srv := ngxServerOf(b); srv != nil {
		for _, l := range srv.own("server_name") {
			for _, n := range l.Args {
				if strings.EqualFold(n, host) {
					return true
				}
			}
		}
	}
	return false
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
		Summary:   "An nginx block lists allowed addresses without deny all, or answers with return where allow and deny lines are in effect, so every client is let in.",
		Rationale: "nginx checks allow and deny lines in order and lets a client in when none of them matches. A list of allow lines without a closing deny all therefore restricts nobody, although it reads as if it did. In the http part a return directive has a similar effect: it runs in the rewrite phase, before the access phase in which allow and deny are checked, so the answer is sent to everyone, also when the lines stand in a block further up. Admin pages, status pages and internal tools are then open while their owner believes they are limited.",
		Detection: "Parses the nginx configuration into its block tree and judges every http, server, location and limit_except block, and stream blocks, that has allow or deny lines of its own (a block with none inherits the whole list of the level above, which is judged there). Fails when the list allows named addresses and refuses nobody else: it ends with such an allow line, or with a deny for only one of 0.0.0.0/0 and ::/0. Both together count as deny all, and deny 0.0.0.0/0 alone does for a server that listens on IPv4 only and takes no client address from a header. Passes where authentication is in effect (auth_basic, auth_request, auth_jwt, another auth directive, or access_by_lua code) for every request the list decides; one protected location does not excuse the rest of the site. In the http part, fails too when a block in which any such list is in effect, its own or an inherited one, has a return that sends a text with status 2xx or a redirect to another site. A redirect within the site or to https:// with $request_uri, a 4xx or 5xx status, an answer without a text and robots.txt pass. In a stream block the list is checked before return, so return is not judged there. A list that ends with another deny line or with allow all is a block list and passes. When an include was not read, a list that may continue there is not reported and the result is Incomplete. Server blocks that listen only on loopback addresses or Unix sockets are left out. Restrictions made with map, geo or if are not judged. No request is sent.",
		Fix:       "End each list of allowed addresses with  deny all; . Where a restricted block only sends a fixed answer, serve that answer from a file, or limit it with a geo variable that is tested before the return. Then run nginx -t and reload.",
		Verify:    "nginx -T | grep -nE '^[[:space:]]*(allow|deny|return) '  shows a deny all after every group of allow lines. Then request the page from an address outside the list: it should answer 403.",
		Refs:      []check.Ref{refNginxAccess, {Title: "nginx development guide, HTTP request phases", URL: "https://nginx.org/en/docs/dev/development_guide.html#http_phases"}},
		Standards: check.Standards{CWE: []string{"CWE-863"}, OWASP: []string{"A01:2025", "A02:2025"}, ASVS: []string{"8.2.1"}, WSTG: []string{"WSTG-ATHZ-02"}, NIST: []string{"AC-3", "CM-6"}, CISTopic: "Web server address based access control"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runNginxTree(ctx, s, "nginx allow and deny lines do not restrict who gets in", "Every list of allowed addresses ends with deny all, and no return answers ahead of its access rules", func(c serverConf) (bad, notes []string) {
				c.tree.walk(func(b *ngxNode) {
					if !b.Block || ngxUnder(b, "rtmp") || ngxLocalServer(ngxServerOf(b)) {
						return
					}
					// Where the block includes a file that was not read, deny all
					// may stand there: the result is then Incomplete.
					if why := ngxOpenAllowList(b); why != "" && !(c.unread() && len(b.own("include")) > 0) {
						bad = append(bad, ngxLabel(b)+": "+why)
					}
					if r := ngxPublicReturn(b); r != nil {
						bad = append(bad, ngxLabel(b)+": return "+noQuery(r.arg(0))+" answers before the allow and deny lines are checked")
					}
				})
				return bad, nil
			})
		},
	})
}
