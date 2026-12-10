package web

import (
	"net/http"
	"sort"
	"strings"
)

// Content Security Policy evaluation for WEB-HDR-002, following the
// fallback and matching rules of W3C CSP Level 3:
//
//   - script-src-elem and script-src-attr fall back to script-src, which
//     falls back to default-src; object-src falls back to default-src;
//     base-uri has no fallback.
//   - 'unsafe-inline' is ignored when the same list has a nonce or a hash.
//   - with 'strict-dynamic', host, scheme and 'self' sources are ignored.
//   - a response may carry several policies (several headers, or several
//     comma-separated policies in one header); content must satisfy all of
//     them, so a weakness counts only when every policy has it.

// cspPolicy is one parsed policy: directive name to source list. The first
// occurrence of a directive wins, as the specification requires.
type cspPolicy map[string][]string

func parseCSP(policy string) cspPolicy {
	p := cspPolicy{}
	for _, raw := range strings.Split(policy, ";") {
		f := strings.Fields(raw)
		if len(f) == 0 {
			continue
		}
		name := strings.ToLower(f[0])
		if _, dup := p[name]; dup {
			continue
		}
		src := make([]string, 0, len(f)-1)
		for _, v := range f[1:] {
			// Keywords, schemes and hosts are case-insensitive; nonce and
			// hash values are not, but only their presence matters here.
			src = append(src, strings.ToLower(v))
		}
		p[name] = src
	}
	return p
}

// lookup returns the source list of the first directive in names that the
// policy defines.
func (p cspPolicy) lookup(names ...string) ([]string, bool) {
	for _, n := range names {
		if v, ok := p[n]; ok {
			return v, true
		}
	}
	return nil, false
}

func hasNonceOrHash(src []string) bool {
	for _, s := range src {
		if strings.HasPrefix(s, "'nonce-") || strings.HasPrefix(s, "'sha256-") || strings.HasPrefix(s, "'sha384-") || strings.HasPrefix(s, "'sha512-") {
			return true
		}
	}
	return false
}

func hasSource(src []string, want string) bool {
	for _, s := range src {
		if s == want {
			return true
		}
	}
	return false
}

// sharedScriptHosts are hosts where anyone can publish a script, so naming
// them in script-src allows an attacker's script too. Suffix entries (with
// a leading dot) match a wildcard source such as *.cloudfront.net; exact
// entries match the bare host with no path.
var sharedScriptHosts = []string{".cloudfront.net", ".amazonaws.com", ".github.io", ".githubusercontent.com", ".herokuapp.com",
	".azurewebsites.net", ".blob.core.windows.net", ".appspot.com", ".netlify.app", ".vercel.app", ".pages.dev", ".web.app", ".firebaseapp.com",
	"cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com"}

// broadScriptSource explains why a source is too wide for scripts, or "".
func broadScriptSource(s string) string {
	switch s {
	case "*", "https:", "http:", "data:", "blob:", "filesystem:", "https://*", "http://*", "*:*":
		return "script source " + s + " allows scripts from almost anywhere"
	}
	host := strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	// A path of more than "/" limits the source, whether it names a file
	// or, with a trailing slash, a folder.
	host, path, _ := strings.Cut(host, "/")
	hasPath := path != ""
	for _, shared := range sharedScriptHosts {
		if strings.HasPrefix(shared, ".") {
			if host == "*"+shared {
				return "script source " + s + " covers a hosting service where anyone can publish a script"
			}
		} else if host == shared && !hasPath {
			return "script source " + s + " is a public package host with no path limit, where any published script is allowed"
		}
	}
	return ""
}

// CSP weakness codes, with the text shown to the user.
var cspText = map[string]string{
	"no-script":     "CSP does not restrict scripts (no script-src or default-src)",
	"unsafe-inline": "CSP allows inline scripts without a nonce or hash",
	"unsafe-eval":   "CSP allows unsafe script evaluation ('unsafe-eval')",
	"no-object":     "CSP does not restrict object-src (no object-src or default-src)",
	"broad-object":  "CSP object-src allows plugins from any origin",
	"no-base-uri":   "CSP uses nonces or hashes but does not set base-uri, so an injected base tag can redirect relative script URLs",
}

// evalCSP returns the weaknesses of one policy: fixed codes from cspText,
// or free-text reasons for broad sources.
func evalCSP(p cspPolicy) []string {
	var out []string
	elem, okElem := p.lookup("script-src-elem", "script-src", "default-src")
	attr, _ := p.lookup("script-src-attr", "script-src", "default-src")
	script, _ := p.lookup("script-src", "default-src")
	if !okElem {
		out = append(out, "no-script")
	} else {
		strict := hasSource(elem, "'strict-dynamic'")
		trusted := hasNonceOrHash(elem)
		if (hasSource(elem, "'unsafe-inline'") && !trusted) || (hasSource(attr, "'unsafe-inline'") && !hasNonceOrHash(attr)) {
			out = append(out, "unsafe-inline")
		}
		if hasSource(script, "'unsafe-eval'") {
			out = append(out, "unsafe-eval")
		}
		if !strict {
			for _, s := range elem {
				if why := broadScriptSource(s); why != "" {
					out = append(out, why)
				}
			}
		}
		if _, ok := p["base-uri"]; !ok && trusted {
			out = append(out, "no-base-uri")
		}
	}
	obj, okObj := p.lookup("object-src", "default-src")
	switch {
	case !okObj:
		out = append(out, "no-object")
	case hasSource(obj, "*") || hasSource(obj, "https:") || hasSource(obj, "http:") || hasSource(obj, "data:"):
		out = append(out, "broad-object")
	}
	return out
}

// splitPolicies returns every policy carried by the header values: one per
// header field and per comma-separated element.
func splitPolicies(values []string) []string {
	var out []string
	for _, v := range values {
		for _, p := range strings.Split(v, ",") {
			if strings.TrimSpace(p) != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// weakCSPHeaders judges all enforced policies together. A script must pass
// each policy, so a script weakness is reported only when every policy that
// restricts scripts has it, and an object-src weakness only when every
// policy that restricts object-src has it. A policy that does not restrict
// scripts (or objects) at all protects nothing there and is left out of
// that count. It returns "" for an acceptable result.
func weakCSPHeaders(values []string) string {
	policies := splitPolicies(values)
	if len(policies) == 0 {
		return "Content-Security-Policy header is empty"
	}
	count := map[string]int{}
	scriptPolicies, objectPolicies := 0, 0
	baseURI := false // any policy that sets base-uri limits the base tag for the page
	for _, raw := range policies {
		seen := map[string]bool{}
		parsed := parseCSP(raw)
		if _, ok := parsed["base-uri"]; ok {
			baseURI = true
		}
		for _, w := range evalCSP(parsed) {
			seen[w] = true
		}
		if !seen["no-script"] {
			scriptPolicies++
		}
		if !seen["no-object"] {
			objectPolicies++
		}
		for w := range seen {
			count[w]++
		}
	}
	var reasons []string
	for w, n := range count {
		need := scriptPolicies
		switch w {
		case "no-script", "no-object":
			need = len(policies)
		case "broad-object":
			need = objectPolicies
		}
		if n == need && !(w == "no-base-uri" && baseURI) {
			if t, ok := cspText[w]; ok {
				w = t
			} else {
				w = "CSP " + w
			}
			reasons = append(reasons, w)
		}
	}
	sort.Strings(reasons)
	return strings.Join(reasons, "; ")
}

// weakCSP judges a single policy string.
func weakCSP(h string) string { return weakCSPHeaders([]string{h}) }

// judgeCSP is the WEB-HDR-002 decision for one response: the failure
// message, or "" when the enforced policy is acceptable.
func judgeCSP(h http.Header) string {
	enforced := h.Values("Content-Security-Policy")
	if len(splitPolicies(enforced)) == 0 {
		if len(h.Values("Content-Security-Policy-Report-Only")) > 0 {
			return "Only Content-Security-Policy-Report-Only is sent; it reports violations but blocks nothing"
		}
		return "Content-Security-Policy header is missing"
	}
	return weakCSPHeaders(enforced)
}
