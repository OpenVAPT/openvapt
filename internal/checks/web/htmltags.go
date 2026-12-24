package web

import (
	htmlesc "html"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// A small, tolerant scanner for the start tags of a home page. It is not an
// HTML parser: it finds tags and their attributes, and steps over comments
// and the text of elements that hold no markup, such as script, style and
// iframe (whose content no browser shows). Inside svg and math a tag that
// ends in /> is complete, as in XML. The contents of
// template and noscript are left out, because a browser that runs scripts
// does not load them. Nothing on the page is executed or requested.

// maxPageBody is the most of a response body the scan reads (sys.HTTPDo).
const maxPageBody = 64 << 10

const maxPageTags, maxTagAttrs = 20000, 64

// htmlTag is one start tag: lower-case names, values with entities decoded.
type htmlTag struct {
	name   string
	attr   map[string]string
	closed bool // written as <name/>
}

func htmlSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }

func asciiLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// commentEnd matches both ends a browser accepts for a comment.
var commentEnd = regexp.MustCompile(`--!?>`)

// scanTags returns the start tags of body in order. An unfinished tag at the
// end is dropped. whole is false when the tag limit was reached.
func scanTags(body string) (out []htmlTag, whole bool) {
	inert := ""  // template or noscript being skipped
	foreign := 0 // depth of open svg and math elements
	for i := 0; i < len(body); {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 || i+lt+1 >= len(body) {
			break
		}
		i += lt + 1
		switch {
		case strings.HasPrefix(body[i:], "!--"):
			// <!--> and <!---> are complete, empty comments.
			rest := body[i+3:]
			if strings.HasPrefix(rest, ">") || strings.HasPrefix(rest, "->") {
				i += 3
				continue
			}
			end := commentEnd.FindStringIndex(rest)
			if end == nil {
				return out, true
			}
			i += 3 + end[1]
		case body[i] == '/' && inert != "" && tagIs(body[i+1:], inert):
			inert = ""
		case body[i] == '/' && foreign > 0 && (tagIs(body[i+1:], "svg") || tagIs(body[i+1:], "math")):
			foreign--
		case asciiLetter(body[i]):
			t, next, ok := readTag(body, i)
			if !ok {
				return out, true
			}
			i = next
			if inert == "" {
				if len(out) == maxPageTags {
					return out, false
				}
				out = append(out, t)
			}
			if t.closed && (foreign > 0 || t.name == "svg" || t.name == "math") {
				continue
			}
			switch t.name {
			case "svg", "math":
				foreign++
			case "script", "style", "textarea", "title", "iframe", "xmp", "noembed", "noframes":
				i = endOfRawText(body, i, t.name)
			case "template", "noscript":
				if inert == "" {
					inert = t.name
				}
			}
		}
	}
	return out, true
}

// tagIs reports whether s begins with the tag name and then ends it.
func tagIs(s, name string) bool {
	return len(s) >= len(name) && strings.EqualFold(s[:len(name)], name) && (len(s) == len(name) || htmlSpace(s[len(name)]) || s[len(name)] == '>' || s[len(name)] == '/')
}

// endOfRawText returns the index of the end tag that closes a raw text
// element whose content starts at i, or the end of the body.
func endOfRawText(body string, i int, name string) int {
	for i < len(body) {
		j := strings.Index(body[i:], "</")
		if j < 0 {
			break
		}
		if i += j; tagIs(body[i+2:], name) {
			return i
		}
		i += 2
	}
	return len(body)
}

// readTag reads the start tag whose name begins at body[i] and returns the
// index after its closing >.
func readTag(body string, i int) (htmlTag, int, bool) {
	j := i
	for j < len(body) && !htmlSpace(body[j]) && body[j] != '>' && body[j] != '/' {
		j++
	}
	t := htmlTag{name: strings.ToLower(body[i:j]), attr: map[string]string{}}
	for {
		t.closed = false
		for j < len(body) && (htmlSpace(body[j]) || body[j] == '/') {
			t.closed = body[j] == '/'
			j++
		}
		if j >= len(body) {
			return t, j, false
		}
		if body[j] == '>' {
			return t, j + 1, true
		}
		start := j
		for j++; j < len(body) && !htmlSpace(body[j]) && body[j] != '=' && body[j] != '>' && body[j] != '/'; {
			j++
		}
		name, value := strings.ToLower(body[start:j]), ""
		k := j
		for k < len(body) && htmlSpace(body[k]) {
			k++
		}
		if k < len(body) && body[k] == '=' {
			for k++; k < len(body) && htmlSpace(body[k]); {
				k++
			}
			if k >= len(body) {
				return t, k, false
			}
			if q := body[k]; q == '"' || q == '\'' {
				end := strings.IndexByte(body[k+1:], q)
				if end < 0 {
					return t, len(body), false
				}
				value, j = body[k+1:k+1+end], k+1+end+1
			} else {
				for j = k; j < len(body) && !htmlSpace(body[j]) && body[j] != '>'; {
					j++
				}
				value = body[k:j]
			}
		}
		if _, dup := t.attr[name]; !dup && len(t.attr) < maxTagAttrs { // the first one counts
			t.attr[name] = htmlesc.UnescapeString(value)
		}
	}
}

// pageLoad is one address the home page loads content from or sends a form
// to, resolved against the page address and any base element.
type pageLoad struct {
	kind      string // script, stylesheet, frame, object or form
	url       *url.URL
	integrity bool // carries a usable integrity value
	upgraded  bool // upgrade-insecure-requests is in effect for it
}

// longName matches a run of characters long enough to be a token.
var longName = regexp.MustCompile(`[A-Za-z0-9_%-]{20,}`)

// where names the address for evidence: the host and the last part of the
// path. The query string and the folders can hold personal data or a token,
// so they are left out, and so is a long run with a digit in the last part.
func (l pageLoad) where() string {
	p := l.url.EscapedPath()
	dir := strings.HasSuffix(p, "/")
	p = strings.Trim(p, "/")
	more := ""
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p, more = p[i+1:], "/..."
	}
	p = longName.ReplaceAllStringFunc(p, func(s string) string {
		if strings.ContainsAny(s, "0123456789") {
			return "[...]"
		}
		return s
	})
	if len(p) > 120 {
		p = p[:120] + "..."
	}
	if dir && p != "" {
		p += "/"
	}
	return l.kind + " " + l.url.Scheme + "://" + l.url.Host + more + "/" + p
}

// pageLoads lists what the home page of st loads or submits to. whole is
// false when a part of the page was not seen.
func pageLoads(st Site) (out []pageLoad, whole bool) {
	base, err := url.Parse(map[bool]string{true: "https", false: "http"}[st.HTTPS] + "://" + st.Label() + "/")
	if err != nil {
		return nil, false
	}
	upgrade := false
	for _, p := range splitPolicies(st.Home.Header.Values("Content-Security-Policy")) {
		_, ok := parseCSP(p)["upgrade-insecure-requests"]
		upgrade = upgrade || ok
	}
	based, head := false, true
	add := func(kind, ref string, integrity bool) {
		// Browsers drop line breaks and tabs inside an address.
		ref = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(strings.TrimSpace(ref))
		if ref == "" {
			return
		}
		u, err := base.Parse(ref)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			return
		}
		out = append(out, pageLoad{kind: kind, url: u, integrity: integrity, upgraded: upgrade})
	}
	tags, whole := scanTags(st.Home.Body)
	for _, t := range tags {
		switch t.name {
		case "body":
			head = false
		case "meta":
			if head && strings.EqualFold(strings.TrimSpace(t.attr["http-equiv"]), "content-security-policy") {
				_, ok := parseCSP(t.attr["content"])["upgrade-insecure-requests"]
				upgrade = upgrade || ok
			}
		case "base":
			if href, ok := t.attr["href"]; ok && !based {
				based = true
				if u, err := base.Parse(strings.TrimSpace(href)); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
					base = u
				}
			}
		case "script":
			add("script", t.attr["src"], usableIntegrity(t.attr["integrity"]))
		case "link":
			for _, rel := range strings.Fields(strings.ToLower(t.attr["rel"])) {
				if rel == "stylesheet" {
					add("stylesheet", t.attr["href"], usableIntegrity(t.attr["integrity"]))
					break
				}
			}
		case "iframe", "frame":
			add("frame", t.attr["src"], false)
		case "object":
			add("object", t.attr["data"], false)
		case "embed":
			add("object", t.attr["src"], false)
		case "form":
			if !strings.EqualFold(strings.TrimSpace(t.attr["method"]), "dialog") {
				add("form", t.attr["action"], false)
			}
		case "button", "input":
			add("form", t.attr["formaction"], false)
		}
	}
	return out, whole && !st.Home.Truncated
}

// usableIntegrity reports an integrity value with a hash browsers accept.
func usableIntegrity(v string) bool {
	for _, h := range strings.Fields(v) {
		h = strings.ToLower(h)
		if strings.HasPrefix(h, "sha256-") || strings.HasPrefix(h, "sha384-") || strings.HasPrefix(h, "sha512-") {
			return true
		}
	}
	return false
}

// loopbackHost reports an address on the visitor's own machine, which
// browsers treat as trustworthy without TLS.
func loopbackHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	a, err := netip.ParseAddr(h)
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || err == nil && a.IsLoopback()
}

// sameOwner reports whether two host names look like one site: equal, one
// below the other, or equal in their last two labels. Two sites under a
// public suffix such as co.uk then count as one, which can only hide a
// finding, never invent one.
func sameOwner(a, b string) bool {
	last := func(h string) string {
		p := strings.Split(strings.ToLower(strings.TrimSuffix(h, ".")), ".")
		return strings.Join(p[max(0, len(p)-2):], ".")
	}
	if _, err := netip.ParseAddr(a); err == nil {
		return strings.EqualFold(a, b)
	}
	return last(a) == last(b)
}
