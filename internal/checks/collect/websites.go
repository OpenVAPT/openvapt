package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/openvapt/openvapt/internal/sys"
)

// WebTarget is one configured site: its name, scheme and the TCP port its
// own listen, Listen or <VirtualHost addr:port> directive names (always a
// decimal port from 1 to 65535; 80 or 443 when the block names none).
type WebTarget struct {
	Name, Scheme, Port string
	// OffLoopback is true when the block this target comes from does not
	// answer on 127.0.0.1. Another site then answers there, whatever host
	// name a request carries, so this one must not be judged from it. The
	// same name and port can be listed twice, once for a block that answers
	// and once for a block on another address that does not.
	OffLoopback bool
}

// OtherAddress marks a result for a block that cannot be reached, when
// another block of the same name and port was assessed.
const OtherAddress = " (another address)"

// maxTargets bounds how many website targets one scan assesses. What is left
// out is named by WebGaps.
const maxTargets = 100

// ErrOffLoopback says why a site that is configured is not requested.
var ErrOffLoopback = errors.New("this site does not appear to be configured to answer on 127.0.0.1, the only address OpenVAPT connects to; another site would answer there")

// reach says whether a listen address can take a connection to 127.0.0.1.
type reach int

const (
	elsewhere reach = iota // another address, IPv6 only, or a Unix socket
	shared                 // every address, or a name this scan does not resolve
	exact                  // 127.0.0.1 itself, which wins over shared
)

type listenAddr struct {
	host  string // nginx keeps the options of a listen line per address
	port  string // "" when the address names none: Apache then means any port
	tls   bool
	reach reach
}

// takes reports whether the address takes connections on port. An address
// without a port only ever stands for a web port here.
func (l listenAddr) takes(port string) bool {
	return l.port == port || l.port == "" && (port == "80" || port == "443")
}

// siteBlock is one <VirtualHost> or server {} block.
type siteBlock struct {
	scheme  string
	listens []listenAddr
	nginx   bool
	// open says that an nginx block includes a file next to its own lines
	// that was not read, and may hold a listen or TLS line.
	open        bool
	sslOn, cert bool // what the block says about TLS apart from its addresses
}

// webConfig is the web server configuration of one scan.
type webConfig struct {
	names  []string // in the order found
	sites  map[string][]siteBlock
	claims []listenAddr    // every address that is exactly 127.0.0.1
	split  map[string]bool // ports where another program may hold 127.0.0.1
	named  map[string]bool // ports of an Apache *:port, which wins over a bare * ("")
	// The Apache main server: its names, its Listen lines, and the blocks
	// that have no name and so use the main one.
	main     []string
	listen   []listenAddr
	mainTLS  bool
	nameless []siteBlock
	targets  []WebTarget
	roots    map[string]bool // document roots, see DocRoots
	oddRoots []string        // document roots that name no fixed folder
	gaps     []string
	sslOn    bool            // the old nginx "ssl on" outside every block
	tls      map[string]bool // nginx addresses where some listen line says ssl
	files    map[string]confFile
	snippets map[string][]string // see snippet
	inBlock  map[string]bool     // files that a block includes
}

// confFile is what one file says outside every block. It counts only when the
// web server reads it there, which is known once every file is read.
type confFile struct {
	text, rest string
	includes   []string // files included outside every block
}

var webConfigs sync.Map // sys.System -> *webConfig, for the duration of one scan

// reachable reports whether a connection to 127.0.0.1:port arrives at this
// address. One for every address loses to any block for exactly 127.0.0.1 on
// the same port, and is uncertain when separate sockets hold the port.
func (w *webConfig) reachable(l listenAddr, port string) bool {
	return l.reach == exact || l.reach == shared && !w.claimed(port) && !w.split[port] && (l.port != "" || !w.named[port])
}

// blockAnswers reports whether the block names port, and whether it takes
// connections to 127.0.0.1 there.
func (w *webConfig) blockAnswers(b siteBlock, port string) (named, ok bool) {
	for _, l := range b.listens {
		if l.takes(port) {
			named = true
			ok = ok || w.reachable(l, port)
		}
	}
	return named, ok
}

// answers is blockAnswers for every block of a name.
func (w *webConfig) answers(name, port string) (named, ok bool) {
	for _, b := range w.sites[name] {
		n, o := w.blockAnswers(b, port)
		named, ok = named || n, ok || o
	}
	return named, ok
}

func (w *webConfig) claimed(port string) bool {
	for _, l := range w.claims {
		if l.takes(port) {
			return true
		}
	}
	return false
}

// offLoopback reports whether a connection to 127.0.0.1:port that asks for
// name is answered by another site.
func (w *webConfig) offLoopback(name, port string) bool {
	blocks := w.sites[name]
	if len(blocks) == 0 {
		return false
	}
	if named, ok := w.answers(name, port); named {
		return !ok
	}
	if port != "80" && port != "443" {
		return false // a mail server or control panel, not a website
	}
	if w.claimed(port) || w.split[port] {
		return true
	}
	for _, b := range blocks {
		if len(b.listens) == 0 {
			return false
		}
		for _, l := range b.listens {
			if l.reach != elsewhere {
				return false
			}
		}
	}
	return true
}

// port picks the port a block is assessed on, among its TLS or its plain
// addresses: the first one that takes connections to 127.0.0.1, else the
// first one it names, else the default port.
func (w *webConfig) port(b siteBlock) string {
	first := ""
	for _, l := range b.listens {
		if l.tls != (b.scheme == "https") {
			continue
		}
		p := l.port
		if p == "" {
			p = sys.DefaultPort(b.scheme)
		}
		if w.reachable(l, p) {
			return p
		}
		if first == "" {
			first = p
		}
	}
	if first == "" {
		first = sys.DefaultPort(b.scheme)
	}
	return first
}

// blockTargets returns what to assess for one block of a name: its site, and
// for an HTTPS site every port where the same block also answers plain HTTP.
func (w *webConfig) blockTargets(name string, b siteBlock) []WebTarget {
	add := func(ts []WebTarget, scheme, port string) []WebTarget {
		t := WebTarget{Name: name, Scheme: scheme, Port: port}
		if named, ok := w.blockAnswers(b, port); named {
			t.OffLoopback = !ok
		} else {
			t.OffLoopback = w.offLoopback(name, port)
		}
		return append(ts, t)
	}
	out := add(nil, b.scheme, w.port(b))
	if b.scheme == "https" {
		for _, l := range b.listens {
			if !l.tls && l.port != "" {
				out = add(out, "http", l.port)
			}
		}
	}
	return out
}

// splitPorts finds the TCP ports where one socket holds exactly 127.0.0.1 and
// another holds a different address. A web server that says "every address"
// may then own only the other one (an Apache Listen line, for example), and
// another program answers on 127.0.0.1.
func splitPorts(s sys.System) map[string]bool {
	ls, _ := Listeners(s)
	lo, all, other := map[int]bool{}, map[int]bool{}, map[int]bool{}
	for _, l := range ls {
		switch {
		case !strings.HasPrefix(l.Proto, "tcp"):
		case l.IP.Equal(net.IPv4(127, 0, 0, 1)):
			lo[l.Port] = true
		case l.Proto == "tcp" && l.IP.IsUnspecified():
			all[l.Port] = true
		case !l.IP.IsLoopback():
			other[l.Port] = true
		}
	}
	out := map[string]bool{}
	for p := range lo {
		if other[p] && !all[p] {
			out[strconv.Itoa(p)] = true
		}
	}
	return out
}

// OffLoopback reports whether a connection to 127.0.0.1:port for the site
// name would be answered by another site. A port that is not a website's
// (mail, a control panel) is never affected.
func OffLoopback(s sys.System, name, port string) bool {
	return webConfigOf(s).offLoopback(name, port)
}

// TLSNames returns the site names whose own configuration serves TLS on port
// 443, or does not say which ports it uses. A name that is only served over
// plain HTTP is left out: another site's certificate would answer for it.
func TLSNames(s sys.System) []string {
	w := webConfigOf(s)
	assessed := map[string]bool{} // WebGaps counts the sites over the limit
	for _, t := range w.targets {
		assessed[t.Name] = true
	}
	var out []string
	for _, name := range w.names {
		for _, b := range w.sites[name] {
			ok := len(b.listens) == 0
			for _, l := range b.listens {
				ok = ok || l.tls && l.takes("443")
			}
			if ok && assessed[name] {
				out = append(out, name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// WebGaps says which part of the web server configuration was not assessed:
// files that could not be read completely, and sites over the limit.
func WebGaps(s sys.System) []string { return webConfigOf(s).gaps }

// WebTargets returns the configured sites, at most maxTargets. The result is shared
// by every check of one scan and must not be changed.
func WebTargets(s sys.System) []WebTarget { return webConfigOf(s).targets }

func webConfigOf(s sys.System) *webConfig {
	s = sys.Base(s)
	if v, ok := webConfigs.Load(s); ok {
		return v.(*webConfig)
	}
	w := &webConfig{sites: map[string][]siteBlock{}, roots: map[string]bool{}, named: map[string]bool{}, tls: map[string]bool{}, split: splitPorts(s),
		files: map[string]confFile{}, snippets: map[string][]string{}, inBlock: map[string]bool{}}
	read := map[string]bool{}
	var found []string
	for _, pat := range vhostPatterns {
		for _, f := range w.glob(s, pat) {
			w.read(s, f, read, 0)
			found = append(found, f)
		}
	}
	// A file that a block includes counts outside the blocks only when
	// another file includes it there.
	for _, f := range found {
		if !w.inBlock[f] {
			w.addOutside(f)
		}
	}
	w.finish()
	seen := map[WebTarget]bool{}
	for _, name := range w.names {
		for _, b := range w.sites[name] {
			for _, t := range w.blockTargets(name, b) {
				if !seen[t] {
					seen[t] = true
					w.targets = append(w.targets, t)
				}
			}
		}
	}
	out := w.targets
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			if out[i].Scheme == out[j].Scheme {
				if out[i].Port == out[j].Port {
					return !out[i].OffLoopback && out[j].OffLoopback
				}
				// Numeric order, so the default port comes first.
				return len(out[i].Port) < len(out[j].Port) || len(out[i].Port) == len(out[j].Port) && out[i].Port < out[j].Port
			}
			return out[i].Scheme < out[j].Scheme
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > maxTargets {
		n := maxTargets
		for n > 1 && out[n-1].Name == out[n].Name {
			n-- // all targets of a name are kept, or none
		}
		if n == 1 {
			n = maxTargets
		}
		w.targets = out[:n]
		w.gaps = append(w.gaps, fmt.Sprintf("%d of the %d website targets in the web server configuration were not assessed: one scan stops at %d", len(out)-n, len(out), maxTargets))
	}
	webConfigs.Store(s, w)
	return w
}

// gap notes once what was left out.
func (w *webConfig) gap(text string) {
	if !slices.Contains(w.gaps, text) {
		w.gaps = append(w.gaps, text)
	}
}

// glob is Glob, sorted, that notes a search which stopped early.
func (w *webConfig) glob(s sys.System, pattern string) []string {
	files, err := s.Glob(pattern)
	if errors.Is(err, sys.ErrTooMany) {
		w.gap(pattern + " matches too many files, so the websites in some of them were not assessed")
	}
	if errors.Is(err, fs.ErrPermission) {
		w.gap("A folder in " + pattern + " could not be listed, so the websites in it were not assessed")
	}
	sort.Strings(files)
	return files
}

// load reads one configuration file, notes its document roots, and reports
// whether it was read completely.
func (w *webConfig) load(s sys.System, path string, lines func(string) string) (string, bool) {
	r, err := s.ReadFile(context.Background(), path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false
	}
	text := lines(string(r.Data))
	if err == nil {
		w.addRoots(text)
	}
	if err != nil || !r.Complete {
		w.gap(path + " could not be read completely, so the websites in it were not assessed")
		return "", false
	}
	return text, true
}

// includes returns the paths that one line of file includes, if any.
func includes(file, line string) []string {
	line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
	f := strings.Fields(strings.TrimSuffix(line, ";"))
	if len(f) < 2 || !strings.EqualFold(f[0], "include") && !strings.EqualFold(f[0], "includeoptional") {
		return nil
	}
	for i, p := range f {
		f[i] = includePath(file, p)
	}
	return f[1:]
}

// followed reports whether this scan reads an included path.
func followed(p string) bool { return safeConfigPattern(p) && !strings.Contains(p, "${") }

// inline returns what stands for one line inside a block of file: the line
// itself, or for an include the snippet of every included file. An include
// line that remains says that something was not read.
func (w *webConfig) inline(s sys.System, file, line string, nginx bool) []string {
	paths := includes(file, line)
	if paths == nil {
		return []string{line}
	}
	var out []string
	for _, p := range paths {
		var files []string
		if followed(p) {
			files = w.glob(s, p)
		}
		if len(files) == 0 {
			out = append(out, line)
			if !followed(p) && !noWebsites.MatchString(p) {
				w.gap(file + " includes " + p + " in a website, which this scan does not read, so the website was not fully assessed")
			}
		}
		for _, f := range files {
			w.inBlock[f] = true
			out = append(out, w.snippet(s, f, nginx)...)
		}
	}
	return out
}

// siteLine matches the lines that name a site or say how it is served.
var siteLine = regexp.MustCompile(`(?i)^\s*(include|includeoptional|servername|serveralias|server_name|listen|sslengine|ssl|ssl_certificate)\s`)

// snippet returns the site lines of a file that a block includes, each once,
// so that many blocks can share one long file.
func (w *webConfig) snippet(s sys.System, path string, nginx bool) []string {
	if out, ok := w.snippets[path]; ok {
		return out
	}
	w.snippets[path] = nil // an include loop ends here
	lines := nginxLines
	if nginx {
		lines = nginxStatements
	}
	text, ok := w.load(s, path, lines)
	if !ok {
		w.snippets[path] = []string{"include " + path + ";"}
		return w.snippets[path]
	}
	var out []string
	seen := map[string]int{} // where in out a line stands; the last one counts
	depth := 0               // inside a location the lines are not about the site
	for _, line := range strings.Split(text, "\n") {
		if nginx {
			depth += strings.Count(line, "{") - strings.Count(line, "}")
		}
		for _, l := range w.inline(s, path, line, nginx) {
			if depth == 0 && siteLine.MatchString(l) {
				if at, ok := seen[l]; ok {
					out[at] = ""
				}
				seen[l] = len(out)
				out = append(out, l)
			}
		}
	}
	out = slices.DeleteFunc(out, func(l string) bool { return l == "" })
	w.snippets[path] = out
	return out
}

// read adds one configuration file and the files it includes, each once.
func (w *webConfig) read(s sys.System, path string, read map[string]bool, depth int) {
	if read[path] {
		return
	}
	if depth > 16 {
		w.gaps = append(w.gaps, path+" is included through more than 16 other files and was not read, so the websites in it were not assessed")
		return
	}
	read[path] = true
	text, ok := w.load(s, path, nginxLines)
	if !ok {
		return
	}
	blocks, rest := vhostBlocks(text, func(line string, nginx bool) []string { return w.inline(s, path, line, nginx) })
	file := confFile{text: text, rest: rest}
	for _, line := range strings.Split(rest, "\n") {
		for _, p := range includes(path, line) {
			if !followed(p) {
				if !noWebsites.MatchString(p) {
					w.gap(path + " includes " + p + ", which this scan does not read, so any website in it was not assessed")
				}
				continue
			}
			for _, f := range w.glob(s, p) {
				w.read(s, f, read, depth+1)
				file.includes = append(file.includes, f)
			}
		}
	}
	w.files[path] = file
	// Decide the scheme per <VirtualHost> or server {} block, so an http-only
	// name in a file that also holds an https block is not tagged https (a
	// fetch that then fails would hide the site).
	for _, b := range blocks {
		for _, l := range b.listens {
			if l.reach == exact {
				w.claims = append(w.claims, l)
			}
			if !b.nginx && (l.host == "0.0.0.0" || l.host == "::") {
				w.named[l.port] = true
			}
			if b.nginx && l.tls {
				w.tls[l.host+":"+l.port] = true
			}
		}
		for _, name := range parseVHostNames(b.text) {
			w.add(name, b.siteBlock)
		}
		if !b.nginx && !apacheName.MatchString(b.text) {
			w.nameless = append(w.nameless, b.siteBlock)
		}
	}
}

// addOutside adds what a file, and every file it includes outside a block,
// says outside every block. Names there (LiteSpeed vhdomain, bare includes)
// use the file-level heuristic for the scheme.
func (w *webConfig) addOutside(path string) {
	file, ok := w.files[path]
	if !ok {
		return
	}
	delete(w.files, path) // each file once
	for _, f := range file.includes {
		w.addOutside(f)
	}
	rest := file.rest
	apache := strings.HasPrefix(path, "/etc/apache2/") || strings.HasPrefix(path, "/etc/httpd/")
	if apache {
		w.readMain(rest)
	}
	scheme := "http"
	lower := strings.ToLower(file.text)
	if strings.Contains(lower, "<virtualhost") && strings.Contains(lower, ":443") || strings.Contains(lower, "listen 443") || strings.Contains(lower, "ssl on") || strings.Contains(lower, "ssl_certificate") {
		scheme = "https"
	}
	for _, name := range parseVHostNames(rest) {
		if !apache {
			w.add(name, siteBlock{scheme: scheme, open: true})
		}
	}
	w.sslOn = w.sslOn || nginxSSLOn.MatchString(rest)
}

func (w *webConfig) add(name string, b siteBlock) {
	if w.sites[name] == nil {
		w.names = append(w.names, name)
	}
	w.sites[name] = append(w.sites[name], b)
}

// readMain notes what an Apache file says outside every <VirtualHost>: the
// name of the main server, and the addresses Apache listens on.
func (w *webConfig) readMain(rest string) {
	for _, name := range parseVHostNames(rest) {
		if _, err := netip.ParseAddr(name); err != nil { // not a site of its own
			w.main = append(w.main, name)
		}
	}
	for _, line := range strings.Split(rest, "\n") {
		if f := strings.Fields(line); len(f) > 1 && strings.EqualFold(f[0], "listen") {
			l := parseListen(f[1:], true)
			l.tls = l.port == "443" || strings.EqualFold(f[len(f)-1], "https")
			w.listen = append(w.listen, l)
		}
	}
	w.mainTLS = w.mainTLS || apacheTLS.MatchString(rest)
}

var (
	apacheName = regexp.MustCompile(`(?im)^\s*servername\s`)
	apacheTLS  = regexp.MustCompile(`(?im)^\s*sslengine\s+"?on\b`)
)

// addMain adds the Apache main server where Apache uses its name: for the
// <VirtualHost> blocks that have none, and on the ports that no block takes.
// A TLS port needs a block, unless the main server itself says SSLEngine on.
func (w *webConfig) addMain() {
	if len(w.listen) == 0 {
		w.listen = []listenAddr{{host: "0.0.0.0", port: "80", reach: shared}}
	}
	own := siteBlock{sslOn: w.mainTLS}
	for _, l := range w.listen {
		if (w.mainTLS || !l.tls) && !w.named[l.port] && !w.named[""] && !w.claimed(l.port) {
			own.listens = append(own.listens, l)
		}
	}
	for _, name := range w.main {
		for _, b := range w.nameless {
			w.add(name, b)
		}
		if len(own.listens) > 0 {
			w.add(name, own)
		}
	}
}

// noWebsites matches packaged files that hold no website: the nginx modules
// of RHEL, the TLS options of certbot and the rules of ModSecurity.
var noWebsites = regexp.MustCompile(`^(/usr/share/nginx/modules/|/etc/letsencrypt/options-ssl-)[^/]*$|^(/etc/modsecurity|/usr/share/modsecurity-crs|/etc/crs4)/`)

// includePath returns the path an include line in file names. A relative one
// starts at the server's own configuration folder.
func includePath(file, p string) string {
	p = strings.Trim(p, `"'`)
	if !strings.HasPrefix(p, "/") {
		for _, base := range []string{"/etc/nginx/", "/etc/apache2/", "/etc/httpd/"} {
			if strings.HasPrefix(file, base) {
				p = base + p
			}
		}
	}
	return filepath.Clean(p)
}

// parseListen reads the arguments of one nginx listen directive, or one
// address of an Apache <VirtualHost>.
func parseListen(args []string, apache bool) listenAddr {
	a := strings.ToLower(strings.Trim(args[0], `"'<>;`))
	if strings.HasPrefix(a, "unix:") {
		return listenAddr{reach: elsewhere}
	}
	l := listenAddr{host: "0.0.0.0", port: listenPort(a), reach: shared}
	if sys.ValidPort(a) {
		return l // a bare port: every address
	}
	host := a
	if strings.HasPrefix(a, "[") {
		host, _, _ = strings.Cut(a[1:], "]")
	} else if i := strings.LastIndex(a, ":"); i >= 0 {
		host = a[:i]
	}
	if host != "*" && host != "_default_" {
		l.host = host
	}
	if host == "localhost" {
		l.host, l.reach = "127.0.0.1", exact
	} else if ip, err := netip.ParseAddr(host); err == nil {
		if l.port == "" && !apache {
			l.port = "80" // nginx: an address without a port means port 80
		}
		l.host = ip.String()
		switch ip = ip.Unmap(); {
		case ip == netip.AddrFrom4([4]byte{127, 0, 0, 1}):
			l.reach = exact
		case ip == netip.IPv4Unspecified():
		case ip == netip.IPv6Unspecified() && (apache || strings.Contains(strings.ToLower(strings.Join(args[1:], " ")), "ipv6only=off")):
		default:
			l.reach = elsewhere // nginx [::] takes IPv6 only unless told otherwise
		}
	}
	return l
}

type vhostBlock struct {
	siteBlock
	text string
}

var nginxSSLOn = regexp.MustCompile(`(?im)^\s*ssl\s+on\s*;`)

var activeVirtualHost = regexp.MustCompile(`(?im)^\s*<virtualhost\b`)

var nginxServer = regexp.MustCompile(`(?i)(^|[\s;{}])(?:server|http)(\s|#[^\n]*\n)*\{`)

// nginxLines rewrites an nginx configuration as one statement per line,
// without comments, which is the form the line readers understand. Braces,
// semicolons and # inside a quoted string or a ${variable} are not syntax, so
// they are masked. Any other text is returned as it is.
func nginxLines(text string) string {
	if !nginxServer.MatchString(text) || activeVirtualHost.MatchString(text) {
		return text
	}
	return nginxStatements(text)
}

func nginxStatements(text string) string {
	mask := func(s string) string {
		return strings.Map(func(r rune) rune {
			if strings.ContainsRune("{};#\n", r) {
				return '_'
			}
			return r
		}, s)
	}
	var out, stmt strings.Builder
	end := func(mark string) {
		if line := strings.Join(strings.Fields(stmt.String()), " "); line != "" || mark == " {" {
			out.WriteString(line + mark + "\n")
		}
		stmt.Reset()
	}
	start := true // at the start of a word, where quotes and # have a meaning
	for i := 0; i < len(text); i++ {
		c := text[i]
		word := false
		switch {
		case start && c == '#':
			n := strings.IndexByte(text[i:], '\n')
			if n < 0 {
				n = len(text) - i
			}
			i += n
			stmt.WriteByte(' ')
		case start && (c == '"' || c == '\''):
			j := i + 1
			for j < len(text) && text[j] != c {
				if text[j] == '\\' {
					j++
				}
				j++
			}
			if j < len(text) {
				stmt.WriteString(mask(text[i : j+1]))
				i = j
			}
			word = true
		case c == '\\' && i+1 < len(text):
			stmt.WriteString(mask(text[i : i+2]))
			i++
			word = true
		case c == '$' && strings.HasPrefix(text[i:], "${"):
			stmt.WriteString("$_")
			i++
			word = true
		case c == '#': // inside a word it is plain text, as in a pattern
			stmt.WriteByte('_')
			word = true
		case c == ';':
			end(";")
		case c == '{':
			end(" {")
		case c == '}' && !start: // inside a word it is plain text
			stmt.WriteByte('_')
			word = true
		case c == '}':
			end("")
			out.WriteString("}\n")
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			stmt.WriteByte(' ')
		default:
			stmt.WriteByte(c)
			word = true
		}
		start = !word
	}
	end("")
	return out.String()
}

// finish works out, once every file is read, which addresses speak TLS.
//
// nginx serves TLS on an address when a listen line for it says ssl, in this
// block or in another one (often a default server without a name), or everywhere with the
// old "ssl on". A certificate or port 443 alone changes nothing. A block
// without a listen line answers plain HTTP on port 80. Where the block includes
// a file that was not read and may say more, a certificate or port 443 is
// taken as TLS.
//
// Apache uses SSLEngine, which may stand in an included file that was not
// read, so port 443 is taken as TLS.
func (w *webConfig) finish() {
	w.addMain()
	for _, blocks := range w.sites {
		for i := range blocks {
			b := &blocks[i]
			if b.scheme != "" {
				continue // a name outside every block, judged by its file
			}
			on := b.sslOn || b.nginx && w.sslOn
			if b.nginx && !b.open && len(b.listens) == 0 {
				b.listens = []listenAddr{{port: "80", reach: shared}}
			}
			b.scheme = "http"
			if len(b.listens) == 0 && (on || b.cert) {
				b.scheme = "https"
			}
			for j := range b.listens {
				l := &b.listens[j]
				l.tls = l.tls || on || b.nginx && w.tls[l.host+":"+l.port] || l.port == "443" && (!b.nginx || b.open)
				if l.tls {
					b.scheme = "https"
				}
			}
		}
	}
}

// vhostBlocks splits a web server configuration into its Apache
// <VirtualHost> blocks and nginx server {} blocks, each with the scheme its
// own directives imply, and returns the text outside every block. inline gives
// the lines that stand for one line inside a block.
func vhostBlocks(text string, inline func(line string, nginx bool) []string) ([]vhostBlock, string) {
	var blocks []vhostBlock
	var rest, body strings.Builder
	var cur vhostBlock
	depth := 0 // nginx brace depth inside a server block
	inApache, inNginx := false, false
	flush := func() {
		cur.text = body.String()
		blocks = append(blocks, cur)
		body.Reset()
	}
	add := func(raw string) {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		lower := strings.ToLower(line)
		switch {
		case !inApache && !inNginx && strings.HasPrefix(lower, "<virtualhost"):
			inApache = true
			cur = vhostBlock{}
			if f := strings.Fields(strings.TrimSuffix(line, ">")); len(f) > 1 {
				for _, a := range f[1:] {
					cur.listens = append(cur.listens, parseListen([]string{a}, true))
				}
			}
			body.WriteString(raw + "\n")
			return
		case inApache:
			body.WriteString(raw + "\n")
			if f := strings.Fields(lower); len(f) > 1 && f[0] == "sslengine" {
				cur.sslOn = strings.Trim(f[1], `"`) == "on" // Apache uses the last value
			}
			if strings.HasPrefix(lower, "</virtualhost") {
				inApache = false
				flush()
			}
			return
		case !inApache && !inNginx && (lower == "server {" || lower == "server{" || strings.HasPrefix(lower, "server ") && strings.HasSuffix(lower, "{")):
			inNginx = true
			cur = vhostBlock{siteBlock: siteBlock{nginx: true}}
			depth = 1
			body.WriteString(raw + "\n")
			return
		case inNginx:
			body.WriteString(raw + "\n")
			if f := strings.Fields(strings.TrimSuffix(lower, ";")); len(f) > 1 {
				switch {
				case f[0] == "listen":
					l := parseListen(f[1:], false)
					l.tls = slices.Contains(f[2:], "ssl") || slices.Contains(f[2:], "quic")
					cur.listens = append(cur.listens, l)
				case f[0] == "include" && depth == 1:
					cur.open = true
				case f[0] == "ssl" && f[1] == "on":
					cur.sslOn = true
				case f[0] == "ssl_certificate":
					cur.cert = true
				}
			}
			depth += strings.Count(line, "{") - strings.Count(line, "}")
			if depth <= 0 {
				inNginx = false
				flush()
			}
			return
		}
		rest.WriteString(raw + "\n")
	}
	for _, raw := range strings.Split(text, "\n") {
		if !inApache && !inNginx {
			add(raw)
			continue
		}
		for _, line := range inline(raw, inNginx) {
			add(line)
		}
	}
	if body.Len() > 0 { // unterminated block: judge what was seen
		flush()
	}
	return blocks, rest.String()
}
