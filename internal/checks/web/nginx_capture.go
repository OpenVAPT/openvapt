package web

import (
	"context"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// What a client can put into an nginx regular expression capture. Used by
// WEB-NGX-015 (line breaks) and WEB-APA-012 (host names). A pattern that Go
// cannot parse (look-around and other PCRE features) is not judged.

// ngxCaptureVar matches a numbered or a named variable.
var ngxCaptureVar = regexp.MustCompile(`\$(?:([1-9])|\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))`)

// ngxPattern returns the regular expression of a location or if block and
// whether it is matched against the decoded request path.
func ngxPattern(b *ngxNode) (pat string, path, ok bool) {
	switch b.Name {
	case "location":
		if mod, p, good := ngxLocation(b); good && strings.HasPrefix(mod, "~") {
			return p, true, true
		}
	case "if":
		// if ($uri ~* "pattern"): the parentheses are part of the words.
		words := strings.Fields(strings.TrimSpace(strings.Join(b.Args, " ")))
		if len(words) > 0 && words[0] == "(" {
			words = words[1:]
		}
		if len(words) < 3 || words[1] != "~" && words[1] != "~*" {
			return "", false, false
		}
		v := strings.TrimPrefix(words[0], "(")
		p := strings.TrimSpace(strings.TrimSuffix(strings.Join(words[2:], " "), ")"))
		return p, v == "$uri" || v == "$document_uri", true
	}
	return "", false, false
}

// ngxCapture finds capture number n, or the one called name, in pat. nginx
// turns the name into a variable, whose case does not matter.
func ngxCapture(pat string, n int, name string) *syntax.Regexp {
	re, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return nil
	}
	var find func(*syntax.Regexp) *syntax.Regexp
	find = func(r *syntax.Regexp) *syntax.Regexp {
		if r.Op == syntax.OpCapture && (name == "" && r.Cap == n || name != "" && strings.EqualFold(r.Name, name)) {
			return r
		}
		for _, s := range r.Sub {
			if f := find(s); f != nil {
				return f
			}
		}
		return nil
	}
	return find(re)
}

// admits reports whether some part of a pattern can match one of the runes.
func admits(r *syntax.Regexp, want ...rune) bool {
	switch r.Op {
	case syntax.OpAnyChar:
		return true
	case syntax.OpAnyCharNotNL:
		for _, w := range want {
			if w != '\n' {
				return true
			}
		}
	case syntax.OpCharClass:
		for i := 0; i+1 < len(r.Rune); i += 2 {
			for _, w := range want {
				if r.Rune[i] <= w && w <= r.Rune[i+1] {
					return true
				}
			}
		}
	}
	for _, s := range r.Sub {
		if admits(s, want...) {
			return true
		}
	}
	return false
}

// pathOnly reports whether everything a pattern matches is empty or begins
// with a slash, so it can only continue a URL after its host.
func pathOnly(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpLiteral:
		return len(r.Rune) > 0 && r.Rune[0] == '/'
	case syntax.OpCapture, syntax.OpPlus, syntax.OpStar, syntax.OpQuest, syntax.OpRepeat:
		return pathOnly(r.Sub[0])
	case syntax.OpConcat:
		for _, s := range r.Sub {
			if !pathOnly(s) {
				return false
			}
			if !mayBeEmpty(s) {
				return true
			}
		}
		return true
	case syntax.OpAlternate:
		for _, s := range r.Sub {
			if !pathOnly(s) {
				return false
			}
		}
		return true
	}
	return mayBeEmpty(r)
}

// mayBeEmpty reports whether a pattern can match without taking a character.
func mayBeEmpty(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpStar, syntax.OpQuest:
		return true
	case syntax.OpRepeat:
		return r.Min == 0 || mayBeEmpty(r.Sub[0])
	case syntax.OpCapture, syntax.OpPlus:
		return mayBeEmpty(r.Sub[0])
	case syntax.OpConcat:
		for _, s := range r.Sub {
			if !mayBeEmpty(s) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, s := range r.Sub {
			if mayBeEmpty(s) {
				return true
			}
		}
	}
	return false
}

// ngxSource says what text a capture was taken from.
type ngxSource int

const (
	fromOther ngxSource = iota // a variable tested by an if
	fromPath                   // the decoded request path
	fromName                   // the host name, by a server_name pattern
)

func ngxFrom(path bool) ngxSource {
	if path {
		return fromPath
	}
	return fromOther
}

// ngxCaptureOf resolves a variable match of ngxCaptureVar used in directive
// d to the capture it holds. A number means the last expression that ran, so
// it is resolved only when that is certain: the nearest enclosing location
// or if with a pattern, and no rewrite and no other if with a pattern next
// to d. A name is looked up in every enclosing block. The regular
// expressions of server_name come last.
func ngxCaptureOf(d *ngxNode, m []string) (group *syntax.Regexp, from ngxSource) {
	if m[1] != "" {
		n, _ := strconv.Atoi(m[1])
		for b := d.Parent; b != nil; b = b.Parent {
			for _, c := range b.Children {
				if c.Name == "rewrite" {
					return nil, fromOther
				}
				if _, _, ok := ngxPattern(c); ok && c.Name == "if" && !ngxHolds(c, d) {
					return nil, fromOther
				}
			}
			if p, path, ok := ngxPattern(b); ok {
				return ngxCapture(p, n, ""), ngxFrom(path)
			}
		}
		// With several patterns it is not certain which one matched.
		if pats := ngxNamePatterns(d); len(pats) == 1 {
			return ngxCapture(pats[0], n, ""), fromName
		}
		return nil, fromOther
	}
	name := m[2] + m[3]
	if d.Name == "rewrite" {
		if g := ngxCapture(d.arg(0), 0, name); g != nil {
			return g, fromPath
		}
	}
	for b := d.Parent; b != nil; b = b.Parent {
		if p, path, ok := ngxPattern(b); ok {
			if g := ngxCapture(p, 0, name); g != nil {
				return g, ngxFrom(path)
			}
		}
	}
	for _, p := range ngxNamePatterns(d) {
		if g := ngxCapture(p, 0, name); g != nil {
			return g, fromName
		}
	}
	return nil, fromOther
}

// ngxNamePatterns returns the regular expressions among the server names of
// the server block around d.
func ngxNamePatterns(d *ngxNode) []string {
	var out []string
	if srv := ngxServerOf(d); srv != nil {
		for _, l := range srv.own("server_name") {
			for _, a := range l.Args {
				if strings.HasPrefix(a, "~") {
					out = append(out, a[1:])
				}
			}
		}
	}
	return out
}

// ngxHolds reports whether block b contains directive d.
func ngxHolds(b, d *ngxNode) bool {
	for p := d.Parent; p != nil; p = p.Parent {
		if p == b {
			return true
		}
	}
	return false
}

// ngxLineBreakVars returns the captures in value that can hold a line break
// taken from the decoded request path.
func ngxLineBreakVars(d *ngxNode, value string, namedOnly bool) []string {
	var out []string
	for _, m := range ngxCaptureVar.FindAllStringSubmatch(value, -1) {
		if namedOnly && m[1] != "" {
			continue
		}
		if g, from := ngxCaptureOf(d, m); g != nil && from == fromPath && admits(g, '\n') {
			out = append(out, m[0]+" from "+g.String())
		}
	}
	return out
}

// ngxClientVar matches variables that hold one value the client writes.
var ngxClientVar = regexp.MustCompile(`(?i)\$\{?(arg|cookie|http)_[a-z0-9_]+`)

// ngxWholeURI matches a target with one slash after the scheme: $request_uri
// and $uri start with a slash, so a request for /name/page supplies the host.
var ngxWholeURI = regexp.MustCompile(`(?i)^(https?|\$scheme|\$\{scheme\}):/\$\{?(request_uri|uri|document_uri)\b`)

// ngxClientHost says how the client chooses the host or port of the target
// of p, or returns "". It covers what ngxHostVar does not: a header, cookie
// or argument value, a capture, and a target built as scheme:/$request_uri.
func ngxClientHost(p *ngxNode) string {
	target := p.arg(0)
	auth := ngxAuthority(target)
	why, name := "", "" // name is the variable that a test may restrict
	if m := ngxWholeURI.FindString(target); m != "" {
		why = "the request path supplies the host"
	} else if m := ngxClientVar.FindString(auth); m != "" && !strings.Contains(strings.ToLower(m), "http_host") {
		name = strings.Replace(m, "{", "", 1)
		why = name + " supplies the host or port"
	} else {
		for _, i := range ngxCaptureVar.FindAllStringSubmatchIndex(auth, -1) {
			sub := make([]string, 4)
			for k := range sub {
				if i[2*k] >= 0 {
					sub[k] = auth[i[2*k]:i[2*k+1]]
				}
			}
			g, from := ngxCaptureOf(p, sub)
			if g == nil || pathOnly(g) || !admits(g, '.') {
				continue
			}
			// A fixed domain after the capture holds unless the capture
			// itself can end the host. nginx refuses a host name with a
			// slash, and current versions one with a question mark.
			if strings.HasPrefix(auth[i[1]:], ".") && (from == fromName || !admits(g, '/', '?')) {
				continue
			}
			name = "$" + sub[1] + sub[2] + sub[3]
			why = sub[0] + " from " + g.String() + " supplies the host"
			break
		}
	}
	if why == "" {
		return ""
	}
	for b := p.Parent; b != nil; b = b.Parent {
		if len(b.own("internal")) > 0 {
			return ""
		}
		// A test of the same variable may refuse other hosts.
		for _, c := range b.own("if") {
			cond := strings.ToLower(strings.Replace(strings.Join(c.Args, " "), "${", "$", 1))
			if name != "" && strings.Contains(cond, strings.ToLower(name)) {
				return ""
			}
		}
	}
	if ngxAuthenticated(p.Parent) || ngxDeniesAll(p.Parent) {
		return ""
	}
	return why
}

func init() {
	check.Register(&check.Check{
		ID:        "WEB-NGX-015",
		Title:     "nginx Copies a Captured Path Part That Can Hold a Line Break",
		Domain:    check.DomainWeb,
		Severity:  check.Medium,
		Category:  check.CatConfig,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		Summary:   "A return, add_header, proxy_set_header, proxy_pass or redirecting rewrite uses a regular expression capture that also matches a line break.",
		Rationale: "nginx matches a location against the request path after decoding it, so an encoded line break in the URL is a real one by then. A dot does not match a line break, but a negated class such as [^/] and the class \\s do. When such a capture is copied into a response header, a redirect or a request to a backend, a crafted link can add headers or split the request (CRLF injection), which leads to cache poisoning, cookie setting and cross-site scripting.",
		Detection: "Parses the nginx configuration tree and looks at every return, add_header, proxy_set_header and proxy_pass that uses a capture ($1 to $9, or a named one) from the regular expression of the location around it, or of an if that tests $uri or $document_uri. Fails when the captured group can match a line break. In a rewrite that sends a redirect only named captures count, because nginx encodes the numbered ones there. A number is judged only when it is certain which expression set it: not when a rewrite or another if with a pattern stands beside the directive or beside a block around it. Values that go through map or set, and patterns with look-around, are not judged. No request is sent.",
		Fix:       "Exclude line breaks in the pattern, for example  location ~ ^/user/([^/\\r\\n]+)$ , or allow only the characters you expect, such as  ([A-Za-z0-9_-]+) . For a redirect that keeps the path use $request_uri. Then run nginx -t and reload.",
		Verify:    "nginx -T | grep -nE 'location ~|return|add_header|proxy_set_header|proxy_pass'  shows no capture such as ([^/]+) used in a header, redirect or proxy target.",
		Refs:      []check.Ref{refNginxPitfalls, {Title: "nginx documentation, location directive (matching against the decoded path)", URL: "https://nginx.org/en/docs/http/ngx_http_core_module.html#location"}, {Title: "CWE-113, Improper Neutralization of CRLF Sequences in HTTP Headers", URL: "https://cwe.mitre.org/data/definitions/113.html"}},
		Standards: check.Standards{CWE: []string{"CWE-93", "CWE-113"}, OWASP: []string{"A05:2025", "A02:2025"}, ASVS: []string{"1.2.1"}, WSTG: []string{"WSTG-INPV-15"}, NIST: []string{"SI-10", "CM-6"}, CISTopic: "Web server redirect and proxy target construction"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runNginxTree(ctx, s, "nginx copies a capture that can hold a line break into a header, redirect or proxy target", "No header, redirect or proxy target uses a capture that can hold a line break", func(c serverConf) (bad, notes []string) {
				c.tree.walk(func(n *ngxNode) {
					value, namedOnly := "", false
					switch n.Name {
					case "return":
						value = strings.Join(n.Args, " ")
						if code := n.arg(0); len(n.Args) > 1 && !strings.HasPrefix(code, "3") {
							return // a response body, not a header
						}
					case "proxy_pass":
						value = n.arg(0)
					case "add_header", "proxy_set_header":
						value = n.arg(1)
					case "rewrite":
						if !ngxRedirectingRewrite(n) {
							return
						}
						value, namedOnly = n.arg(1), true
					default:
						return
					}
					if v := ngxLineBreakVars(n, value, namedOnly); len(v) > 0 {
						bad = append(bad, n.File+": "+n.evidence()+" ("+strings.Join(v, ", ")+")")
					}
				})
				return bad, nil
			})
		},
	})
}
