package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// serverConf is the merged, comment-free configuration of one web server
// (nginx or Apache) as read from its main file and every include it names
// under the server's own configuration folder. It is read-only input for the
// WEB-NGX and WEB-APA hardening checks; nothing is executed or reloaded.
type serverConf struct {
	Paths      []string     // files that were read, in include order
	Lines      []confLine   // directives with comments removed
	Complete   bool         // false when a file was truncated or unreadable, or a cap was reached
	Outside    bool         // an include points outside the configuration folders and was not read
	Found      bool         // at least one configuration file was readable
	Present    bool         // the server appears installed (folder or binary exists)
	kind       serverKind   // nginx or apache
	skip       check.Result // ready-made Skip or Incomplete result when !Found
	serverRoot string       // Apache ServerRoot when set and under the prefixes
	// tlsFloor is the system crypto library floor, read only for rules that
	// set wantFloor. A directive that lists TLS 1.0 or 1.1 cannot take
	// effect when the library already refuses those versions.
	tlsFloor collect.TLSFloor
	// tree is the nginx configuration as a block tree (nil for Apache), for
	// rules judged per server block with nginx inheritance.
	tree *ngxNode
}

// unread reports whether a part of the configuration was not seen, so that
// not finding a setting proves nothing. Apache rules judge an include that
// points outside the folders one by one (see their incomplete hooks).
func (c serverConf) unread() bool {
	return !c.Complete || c.Outside && c.kind.name == nginxKind.name
}

type confLine struct {
	Key   string // lower-case directive name
	Value string // the rest of the line, trimmed, without a trailing ';'
	Raw   string // the trimmed original line, for evidence
	File  string
}

type serverKind struct {
	name     string
	roots    []string // configuration entry points (globs allowed)
	includes []string // directive names that pull in other files
	prefixes []string // include targets must stay under these folders
	extra    []string // or match one of these exact patterns outside them
	markers  []string // paths whose existence means the server is installed
}

var nginxKind = serverKind{
	name:     "nginx",
	roots:    []string{"/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf"},
	includes: []string{"include"},
	prefixes: []string{"/etc/nginx/", "/usr/local/nginx/conf/"},
	extra:    []string{"/etc/letsencrypt/options-ssl-nginx.conf", "/usr/share/nginx/modules/*.conf"},
	markers:  []string{"/etc/nginx", "/usr/sbin/nginx", "/usr/local/nginx"},
}

var apacheKind = serverKind{
	name:     "Apache",
	roots:    []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/etc/apache2/httpd.conf"},
	includes: []string{"include", "includeoptional"},
	prefixes: []string{"/etc/apache2/", "/etc/httpd/"},
	extra:    []string{"/etc/letsencrypt/options-ssl-apache.conf"},
	markers:  []string{"/etc/apache2", "/etc/httpd", "/usr/sbin/apache2", "/usr/sbin/httpd"},
}

// readServerConf reads the configuration tree of one web server. Includes are
// followed only when they stay under the server's own configuration folders
// or name one of the few packaged files in kind.extra (the TLS options file
// certbot writes, the module files of the RHEL nginx package), to a bounded
// depth, and each file is read once.
func readServerConf(ctx context.Context, s sys.System, k serverKind) serverConf {
	c := serverConf{kind: k}
	for _, m := range k.markers {
		if _, err := s.Stat(m); err == nil {
			c.Present = true
			break
		}
	}
	c.Complete = true
	if k.name == nginxKind.name {
		readNginxTree(ctx, s, &c)
	} else {
		seen := map[string]bool{}
		for _, root := range k.roots {
			for _, p := range c.expand(s, root) {
				readConfTree(ctx, s, &c, p, seen, 0)
			}
		}
	}
	c.Found = len(c.Paths) > 0
	if !c.Found {
		target := strings.Join(k.roots, ", ")
		if c.Present {
			c.skip = check.IncompleteR(target, k.name+" appears installed but its configuration could not be read")
		} else {
			c.skip = check.SkipR(target, k.name+" is not installed")
		}
	}
	return c
}

func expand(s sys.System, pattern string) []string {
	if !strings.ContainsAny(pattern, "*?[") {
		return []string{pattern}
	}
	m, _ := s.Glob(pattern)
	sort.Strings(m)
	return m
}

// expand is expand that notes a search which did not see every file.
func (c *serverConf) expand(s sys.System, pattern string) []string {
	if strings.ContainsAny(pattern, "*?[") {
		if _, err := s.Glob(pattern); err != nil {
			c.Complete = false
		}
	}
	return expand(s, pattern)
}

func readConfTree(ctx context.Context, s sys.System, c *serverConf, path string, seen map[string]bool, depth int) {
	if seen[path] {
		return
	}
	if depth > 16 || len(c.Paths) >= 200 {
		c.Complete = false // part of the configuration was not seen
		return
	}
	seen[path] = true
	r, err := c.read(ctx, s, path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.Complete = false // the file exists but could not be read
		}
		return
	}
	c.Paths = append(c.Paths, path)
	c.Complete = c.Complete && r.Complete
	sc := bufio.NewScanner(strings.NewReader(string(r.Data)))
	sc.Buffer(nil, len(r.Data)+1) // no line is too long
	for sc.Scan() {
		text := sc.Text()
		// A line that ends in one backslash continues on the next line, as
		// Apache reads it (two backslashes are a literal backslash).
		for strings.HasSuffix(text, `\`) && !strings.HasSuffix(text, `\\`) && sc.Scan() {
			text = strings.TrimSuffix(text, `\`) + sc.Text()
		}
		raw := strings.TrimSpace(text)
		if i := strings.Index(raw, "#"); i >= 0 {
			raw = strings.TrimSpace(raw[:i])
		}
		if raw == "" {
			continue
		}
		c.addLine(ctx, s, path, raw, seen, depth)
	}
}

// addLine records one Apache directive line and follows it when it is an
// include. nginx is read by readNginxTree, which honours quotes and blocks.
func (c *serverConf) addLine(ctx context.Context, s sys.System, file, raw string, seen map[string]bool, depth int) {
	line := strings.TrimSpace(strings.TrimSuffix(raw, ";"))
	f := strings.Fields(line)
	if len(f) == 0 {
		return
	}
	key := strings.ToLower(f[0])
	val := strings.TrimSpace(strings.TrimPrefix(line, f[0]))
	c.Lines = append(c.Lines, confLine{Key: key, Value: val, Raw: raw, File: file})
	if key == "serverroot" {
		if root := strings.Trim(val, `"'`); underPrefixes(strings.TrimSuffix(root, "/")+"/", c.kind.prefixes) {
			c.serverRoot = strings.TrimSuffix(root, "/")
		} else {
			// Relative includes resolve under a folder that is not read.
			c.Outside = true
		}
		return
	}
	if !isInclude(c.kind, key) {
		return
	}
	for _, p := range f[1:] {
		p = strings.Trim(p, `"'`)
		if strings.Contains(p, "${") {
			// A variable (Define, or an environment value such as
			// APACHE_CONFDIR) is not resolved, so the target is unknown.
			c.Outside = true
			continue
		}
		if !strings.HasPrefix(p, "/") {
			// Relative includes resolve against the server root: an
			// explicit ServerRoot when seen, otherwise the configuration
			// folder the current file lives in (/etc/nginx, /etc/httpd).
			p = c.baseDir(file) + "/" + p
		}
		for _, file := range c.includeFiles(s, p) {
			readConfTree(ctx, s, c, file, seen, depth+1)
		}
	}
}

// includeFiles returns the files an include pattern names that may be read:
// those under the server's own configuration folders, and those whose full
// path matches one of the exact patterns in kind.extra. Any other target is
// not read (never a key, certificate, account or renewal file) and is
// recorded in Outside, because what it sets is unknown.
func (c *serverConf) includeFiles(s sys.System, pat string) []string {
	if underPrefixes(pat, c.kind.prefixes) {
		return c.expand(s, pat)
	}
	if !c.extraFile(pat) {
		c.Outside = true
		return nil
	}
	var out []string
	for _, file := range c.expand(s, pat) {
		if c.extraFile(file) {
			out = append(out, file)
		} else {
			c.Outside = true
		}
	}
	return out
}

// extraFile reports whether p matches one of the exact patterns in
// kind.extra. A "*" never crosses a folder, and ".." is refused.
func (c *serverConf) extraFile(p string) bool {
	if strings.Contains(p, "..") {
		return false
	}
	for _, pat := range c.kind.extra {
		if ok, err := path.Match(pat, p); err == nil && ok {
			return true
		}
	}
	return false
}

// read opens one configuration file. A file outside the server's own
// folders (kind.extra) is read only when it is a regular file reached
// through no symbolic link.
func (c *serverConf) read(ctx context.Context, s sys.System, p string) (sys.ReadResult, error) {
	if underPrefixes(p, c.kind.prefixes) {
		return s.ReadFile(ctx, p)
	}
	return sys.ReadFileNoFollow(ctx, s, p)
}

func (c *serverConf) baseDir(current string) string {
	if c.serverRoot != "" {
		return c.serverRoot
	}
	for _, pre := range c.kind.prefixes {
		if strings.HasPrefix(current, pre) {
			return strings.TrimSuffix(pre, "/")
		}
	}
	return strings.TrimSuffix(c.kind.prefixes[0], "/")
}

func isInclude(k serverKind, key string) bool {
	for _, i := range k.includes {
		if key == i {
			return true
		}
	}
	return false
}

func underPrefixes(p string, prefixes []string) bool {
	if strings.Contains(p, "..") {
		return false
	}
	for _, pre := range prefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// directive returns every line whose directive name matches key.
func (c serverConf) directive(key string) []confLine {
	var out []confLine
	for _, l := range c.Lines {
		if l.Key == strings.ToLower(key) {
			out = append(out, l)
		}
	}
	return out
}

// has reports whether any directive named key has a value for which want
// returns true. Values are compared in lower case.
func (c serverConf) has(key string, want func(string) bool) bool {
	for _, l := range c.directive(key) {
		if want(strings.ToLower(l.Value)) {
			return true
		}
	}
	return false
}

// anyValue reports whether any directive named key is present at all.
func (c serverConf) anyValue(key string) bool { return len(c.directive(key)) > 0 }

// evidenceFor renders the matching lines as "file: line" evidence.
func (c serverConf) evidenceFor(keys ...string) []string {
	var out []string
	for _, k := range keys {
		for _, l := range c.directive(k) {
			out = append(out, l.File+": "+l.Raw)
		}
	}
	return out
}

// serverRule is one configuration-file hardening check for nginx or Apache.
// evaluate returns bad=true with evidence when the weakness is present.
type serverRule struct {
	id, title                                string
	sev                                      check.Severity
	cat                                      check.Category
	cvss, summary, rationale, detection, fix string
	verify                                   string
	refs                                     []check.Ref
	std                                      check.Standards
	kind                                     serverKind
	evaluate                                 func(c serverConf) (bad bool, ev []string)
	// evaluateSys, when set, replaces evaluate for rules that must also look
	// at the file system (for example whether a document root holds the
	// files a missing deny rule would expose).
	evaluateSys func(ctx context.Context, s sys.System, c serverConf) (bad bool, ev []string)
	// skip, when set and true, reports Skip with the message before anything
	// is evaluated (for example a TLS rule when no site is served over TLS).
	skip func(c serverConf) (bool, string)
	// skipSys is skip for rules whose applicability depends on the machine
	// (for example whether the served certificate names an OCSP responder).
	skipSys func(ctx context.Context, s sys.System, c serverConf) (bool, string)
	// wantFloor asks for the system TLS floor to be read into c.tlsFloor.
	wantFloor bool
	// pass, when set, replaces passMsg so a Pass can say why (for example
	// that the library floor, not the directive, forbids TLS 1.0).
	pass func(c serverConf) string
	// incomplete, when set, turns a would-be Pass into Incomplete when the
	// configuration leaves the setting undecidable (for example a default
	// that depends on the software version). It never changes a Fail.
	incomplete func(c serverConf) (bool, string)
	// unseen, when set, lists paths this rule needs and may not open. It
	// turns a would-be Pass into Incomplete.
	unseen  func(ctx context.Context, s sys.System, c serverConf) []string
	passMsg string
}

func registerServerRule(r serverRule) {
	effort := check.EffortLow
	check.Register(&check.Check{
		ID: r.id, Title: r.title, Domain: check.DomainWeb, Severity: r.sev, Category: r.cat, Effort: effort, CVSS: r.cvss,
		Summary: r.summary, Rationale: r.rationale, Detection: r.detection, Fix: r.fix, Verify: r.verify, Refs: r.refs, Standards: r.std,
		Run: func(ctx context.Context, s sys.System) []check.Result {
			c := readServerConf(ctx, s, r.kind)
			if !c.Found {
				return []check.Result{c.skip}
			}
			target := c.Paths[0]
			if r.skip != nil {
				if hit, msg := r.skip(c); hit {
					return []check.Result{check.SkipR(target, msg)}
				}
			}
			if r.skipSys != nil {
				if hit, msg := r.skipSys(ctx, s, c); hit {
					return []check.Result{check.SkipR(target, msg)}
				}
			}
			if r.wantFloor {
				c.tlsFloor = collect.SystemTLSFloor(ctx, s)
			}
			var bad bool
			var ev []string
			if r.evaluateSys != nil {
				bad, ev = r.evaluateSys(ctx, s, c)
			} else {
				bad, ev = r.evaluate(c)
			}
			if bad {
				if c.unread() {
					ev = append(ev, "Part of the configuration was not read, so a setting in it was not seen")
					return []check.Result{check.UnsetR(target, r.summary, ev...)}
				}
				return []check.Result{check.FailR(target, r.summary, ev...)}
			}
			if c.unread() {
				return []check.Result{check.IncompleteR(target, "Configuration input was truncated or could not be parsed, or an include was not followed (outside the folders this check reads, unreadable or past the limit); the setting could not be confirmed")}
			}
			if r.incomplete != nil {
				if hit, msg := r.incomplete(c); hit {
					return []check.Result{check.IncompleteR(target, msg, ev...)}
				}
			}
			if r.unseen != nil {
				if paths := r.unseen(ctx, s, c); len(paths) > 0 {
					return []check.Result{check.IncompleteR(target, "The user running the scan may not open every folder this check needs", paths...)}
				}
			}
			msg := r.passMsg
			if r.pass != nil {
				msg = r.pass(c)
			}
			if msg == "" {
				msg = "The hardening setting is present"
			}
			return []check.Result{check.PassR(target, msg, ev...)}
		},
	})
}

// Shared TLS judgement for nginx ssl_protocols / Apache SSLProtocol values.

// weakTLSProtocols returns the protocol names in v that are below TLS 1.2.
// nginx lists the allowed versions ("TLSv1 TLSv1.1 TLSv1.2"); Apache uses
// "+TLSv1.2" and "-all" style tokens. Both are handled: an Apache value
// starting with "all" or "-all" is expanded to the explicit list first.
func weakTLSProtocols(v string) []string {
	v = strings.ToLower(v)
	allowed := map[string]bool{}
	fields := strings.Fields(v)
	for _, f := range fields {
		switch {
		case f == "all" || f == "+all":
			for _, p := range []string{"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"} {
				allowed[p] = true
			}
		case f == "-all":
			allowed = map[string]bool{}
		case strings.HasPrefix(f, "-"):
			delete(allowed, strings.TrimPrefix(f, "-"))
		case strings.HasPrefix(f, "+"):
			allowed[strings.TrimPrefix(f, "+")] = true
		default:
			allowed[f] = true
		}
	}
	var weak []string
	for _, p := range []string{"sslv2", "sslv3", "tlsv1", "tlsv1.1"} {
		if allowed[p] {
			weak = append(weak, p)
		}
	}
	return weak
}

// Cipher list judgement for nginx ssl_ciphers and Apache SSLCipherSuite.
// The value is an OpenSSL cipher string (openssl-ciphers(1)): tokens joined
// by ':', ',' or spaces. "!X" removes X for good, "-X" removes it, "+X" only
// reorders, "A+B" means suites matching both, and "@SECLEVEL=n" sets the
// library security level. Guidance: RFC 9325 and the Mozilla TLS guidelines.

// cipherGroup maps an OpenSSL group keyword (lower case) to the weakness
// class it brings in. A class is also the key an exclusion is matched on.
var cipherGroup = map[string]string{
	"low": "low", "exp": "export", "export": "export", "export40": "export", "export56": "export",
	"null": "enull", "enull": "enull", "anull": "anull", "adh": "anull", "aecdh": "anull", "dh_anon": "anull",
	"rc4": "rc4", "3des": "3des", "des": "des", "md5": "md5", "krsa": "krsa", "sha1": "sha1", "sha": "sha1",
	"idea": "idea", "seed": "seed", "camellia": "camellia", "psk": "psk", "srp": "srp", "rc2": "rc2",
	"complementofall": "enull", "medium": "medium",
}

// cipherWhy explains each weakness class in the evidence.
var cipherWhy = map[string]string{
	"low": "56 and 64 bit suites", "export": "export grade suites", "enull": "no encryption", "anull": "no authentication",
	"rc4": "RC4", "3des": "3DES", "des": "single DES", "md5": "MD5", "krsa": "RSA key exchange without forward secrecy",
	"sha1": "CBC suites with a SHA-1 MAC", "idea": "IDEA", "seed": "SEED", "camellia": "Camellia", "psk": "pre-shared key suites",
	"srp": "SRP suites", "rc2": "RC2", "medium": "the MEDIUM group, which holds 3DES or RC4 depending on the OpenSSL version",
	"all": "every suite except eNULL", "seclevel": "a security level that permits keys and hashes below 112 bits of strength",
}

// suiteClasses returns the weakness classes of one explicit suite name such
// as AES128-SHA or ECDHE-RSA-DES-CBC3-SHA (lower case).
func suiteClasses(name string) []string {
	var out []string
	parts := strings.Split(name, "-")
	has := func(p string) bool {
		for _, x := range parts {
			if x == p {
				return true
			}
		}
		return false
	}
	switch {
	case has("adh") || has("aecdh"):
		out = append(out, "anull")
	case has("psk") || strings.HasPrefix(name, "psk"):
		out = append(out, "psk")
	case has("srp"):
		out = append(out, "srp")
	case !has("ecdhe") && !has("dhe") && !has("edh") && !has("ecdh") && !has("dh"):
		out = append(out, "krsa") // no key exchange prefix means static RSA
	}
	for _, kv := range [][2]string{{"null", "enull"}, {"rc4", "rc4"}, {"cbc3", "3des"}, {"3des", "3des"}, {"md5", "md5"}, {"idea", "idea"},
		{"seed", "seed"}, {"rc2", "rc2"}, {"exp", "export"}, {"exp1024", "export"}} {
		if has(kv[0]) {
			out = append(out, kv[1])
		}
	}
	if has("des") && !has("cbc3") {
		out = append(out, "des")
	}
	if strings.HasPrefix(name, "camellia") || has("camellia128") || has("camellia256") {
		out = append(out, "camellia")
	}
	if parts[len(parts)-1] == "sha" {
		out = append(out, "sha1")
	}
	return out
}

// weakCiphers returns the offending tokens of an OpenSSL cipher string, each
// with the reason. DEFAULT is not flagged: in OpenSSL 1.1.0 and later it
// already leaves out NULL, anonymous, export, RC4 and 3DES suites.
func weakCiphers(list string) []string {
	// "DEFAULT@SECLEVEL=0" is two tokens, like "DEFAULT:@SECLEVEL=0".
	list = strings.ReplaceAll(list, "@", ":@")
	tokens := strings.FieldsFunc(strings.ToLower(list), func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == '\t' })
	excluded := map[string]bool{}
	for _, tok := range tokens {
		if strings.HasPrefix(tok, "!") {
			name := strings.TrimPrefix(tok, "!")
			if cl, ok := cipherGroup[name]; ok {
				excluded[cl] = true
			}
			if name == "rsa" {
				excluded["krsa"] = true
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(tok, class string) {
		if excluded[class] || seen[tok+"/"+class] {
			return
		}
		seen[tok+"/"+class] = true
		out = append(out, tok+" ("+cipherWhy[class]+")")
	}
	for _, tok := range tokens {
		switch {
		case tok == "" || strings.HasPrefix(tok, "!") || strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+"):
			continue
		case strings.HasPrefix(tok, "@"):
			if tok == "@seclevel=0" || tok == "@seclevel=1" {
				add(tok, "seclevel")
			}
			continue
		case tok == "all":
			add(tok, "all")
			continue
		case tok == "high":
			// HIGH includes anonymous suites unless they are removed.
			add(tok, "anull")
			continue
		}
		if strings.Contains(tok, "-") && !strings.Contains(tok, "+") {
			classes := suiteClasses(tok)
			removed := false // an earlier or later !X removes the suite for good
			for _, cl := range classes {
				removed = removed || excluded[cl]
			}
			for _, cl := range classes {
				if !removed {
					add(tok, cl)
				}
			}
			continue
		}
		for _, part := range strings.Split(tok, "+") {
			if cl, ok := cipherGroup[part]; ok {
				add(tok, cl)
			}
		}
	}
	return out
}

// weakProtocolLines returns the directive lines (ssl_protocols or
// SSLProtocol) that still allow a version below TLS 1.2, rendered as
// evidence.
func weakProtocolLines(c serverConf, key string) []string {
	var ev []string
	for _, l := range c.directive(key) {
		if w := weakTLSProtocols(l.Value); len(w) > 0 {
			ev = append(ev, l.File+": "+l.Raw+" (allows "+strings.Join(w, ", ")+")")
		}
	}
	return ev
}

// floorOverrides reports whether the system crypto library floor already
// refuses TLS 1.0 and 1.1, so a permissive directive has no effect.
func floorOverrides(c serverConf) bool { return c.tlsFloor.Known && c.tlsFloor.Forbids }

const floorPassMsg = "The directive still lists TLS 1.0 or 1.1, but the system crypto library floor refuses them, so they cannot be negotiated; tidy the directive so the configuration says what it does"

// servedOCSP is what the loopback handshakes say about OCSP responders in
// the leaf certificates this machine serves.
type servedOCSP struct {
	read    int      // certificates read
	with    []string // "<site> (responder <host>)" for certificates naming a responder
	without []string // site names whose certificate names none
}

var servedOCSPCache sync.Map // sys.System -> servedOCSP

// readServedOCSP performs one ordinary handshake with each https site of
// the local web server configuration (at most 20) and reads the OCSP
// responder URLs from the leaf certificate. Nothing connects to a responder.
func readServedOCSP(ctx context.Context, s sys.System) servedOCSP {
	s = sys.Base(s)
	if v, ok := servedOCSPCache.Load(s); ok {
		return v.(servedOCSP)
	}
	var o servedOCSP
	n := 0
	for _, t := range collect.WebTargets(s) {
		if t.Scheme != "https" || t.OffLoopback {
			continue
		}
		if n++; n > 20 {
			break
		}
		info, err := s.TLS(ctx, t.Port, t.Name, tls.VersionTLS12, tls.VersionTLS13)
		if err != nil || info.NotAfter.IsZero() {
			continue
		}
		o.read++
		label := sys.HTTPRequest{Scheme: "https", Vhost: t.Name, Port: t.Port}.HostHeader()
		if len(info.OCSPServers) == 0 {
			o.without = append(o.without, label)
			continue
		}
		host := info.OCSPServers[0]
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Host
		}
		o.with = append(o.with, label+" (responder "+host+")")
	}
	if ctx.Err() == nil {
		servedOCSPCache.Store(s, o)
	}
	return o
}

// ocspSkip is the skipSys of the stapling rules: when stapling is off and
// every served certificate that could be read names no OCSP responder,
// there is nothing to staple and the rule does not apply.
func ocspSkip(tlsConfigured func(serverConf) bool, directive string) func(context.Context, sys.System, serverConf) (bool, string) {
	return func(ctx context.Context, s sys.System, c serverConf) (bool, string) {
		if !tlsConfigured(c) || c.has(directive, on) {
			return false, ""
		}
		o := readServedOCSP(ctx, s)
		if o.read == 0 || len(o.with) > 0 {
			return false, ""
		}
		return true, "The certificate served for " + strings.Join(o.without, ", ") + " names no OCSP responder, so there is nothing to staple and no change is needed"
	}
}

// ocspEvidence says what the served certificates showed, for a stapling
// rule that is about to report.
func ocspEvidence(ctx context.Context, s sys.System) []string {
	o := readServedOCSP(ctx, s)
	if o.read == 0 {
		return []string{"no served certificate could be read on 127.0.0.1, so this is judged from the configuration alone; it matters only when the certificate carries an OCSP responder URL (openssl x509 -noout -ocsp_uri)"}
	}
	return []string{"served certificate names an OCSP responder: " + strings.Join(o.with, ", ")}
}
