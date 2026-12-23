package collect

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"github.com/openvapt/openvapt/internal/sys"
)

// WebTarget is one configured site: its name, scheme and the TCP port its
// own listen, Listen or <VirtualHost addr:port> directive names (always a
// decimal port from 1 to 65535; 80 or 443 when the block names none).
type WebTarget struct {
	Name, Scheme, Port string
	// OffLoopback is true when the configuration does not make this site
	// answer on 127.0.0.1. Another site then answers there, whatever host
	// name a request carries, so the site must not be judged from it.
	OffLoopback bool
}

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
}

// webConfig is the web server configuration of one scan.
type webConfig struct {
	names   []string // in the order found
	sites   map[string][]siteBlock
	claims  []listenAddr // every address that is exactly 127.0.0.1
	targets []WebTarget
}

var webConfigs sync.Map // sys.System -> *webConfig, for the duration of one scan

// answers reports whether the name has a block on port, and whether one of
// them takes connections to 127.0.0.1. A block for every address loses to
// any block for exactly 127.0.0.1 on the same port.
func (w *webConfig) answers(name, port string) (named, ok bool) {
	for _, b := range w.sites[name] {
		for _, l := range b.listens {
			if l.takes(port) {
				named = true
				ok = ok || l.reach == exact || l.reach == shared && !w.claimed(port)
			}
		}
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
	if w.claimed(port) {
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

// port picks the port a block is assessed on: the first one that takes
// connections to 127.0.0.1, else the first one it names.
func (w *webConfig) port(b siteBlock) string {
	hasTLS := false
	for _, l := range b.listens {
		hasTLS = hasTLS || l.tls
	}
	first := ""
	for _, l := range b.listens {
		if b.scheme == "https" && hasTLS && !l.tls {
			continue
		}
		p := l.port
		if p == "" {
			p = sys.DefaultPort(b.scheme)
		}
		if l.reach == exact || l.reach == shared && !w.claimed(p) {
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

// OffLoopback reports whether a connection to 127.0.0.1:port for the site
// name would be answered by another site. A port that is not a website's
// (mail, a control panel) is never affected.
func OffLoopback(s sys.System, name, port string) bool {
	return webConfigOf(s).offLoopback(name, port)
}

// WebTargets returns the configured sites, at most 50. The result is shared
// by every check of one scan and must not be changed.
func WebTargets(s sys.System) []WebTarget { return webConfigOf(s).targets }

func webConfigOf(s sys.System) *webConfig {
	if v, ok := webConfigs.Load(s); ok {
		return v.(*webConfig)
	}
	w := &webConfig{sites: map[string][]siteBlock{}}
	read := map[string]bool{}
	for _, pat := range vhostPatterns {
		files, _ := s.Glob(pat)
		for _, f := range files {
			w.read(s, f, read, 0)
		}
	}
	seen := map[WebTarget]bool{}
	for _, name := range w.names {
		for _, b := range w.sites[name] {
			t := WebTarget{Name: name, Scheme: b.scheme, Port: w.port(b)}
			if seen[t] {
				continue
			}
			seen[t] = true
			t.OffLoopback = w.offLoopback(name, t.Port)
			w.targets = append(w.targets, t)
		}
	}
	out := w.targets
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			if out[i].Scheme == out[j].Scheme {
				// Numeric order, so the default port comes first.
				return len(out[i].Port) < len(out[j].Port) || len(out[i].Port) == len(out[j].Port) && out[i].Port < out[j].Port
			}
			return out[i].Scheme < out[j].Scheme
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > 50 {
		w.targets = out[:50]
	}
	webConfigs.Store(s, w)
	return w
}

// read adds one configuration file and the files it includes, each once.
func (w *webConfig) read(s sys.System, path string, read map[string]bool, depth int) {
	if depth > 16 || read[path] {
		return
	}
	read[path] = true
	r, err := s.ReadFile(context.Background(), path)
	if err != nil || !r.Complete {
		return
	}
	text := string(r.Data)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		fields := strings.Fields(strings.TrimSuffix(line, ";"))
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "include" || key == "includeoptional" {
			for _, p := range fields[1:] {
				if !safeConfigPattern(p) {
					continue
				}
				files, _ := s.Glob(strings.Trim(p, `"'`))
				sort.Strings(files)
				for _, f := range files {
					w.read(s, f, read, depth+1)
				}
			}
		}
	}
	add := func(name string, b siteBlock) {
		if w.sites[name] == nil {
			w.names = append(w.names, name)
		}
		w.sites[name] = append(w.sites[name], b)
	}
	// Decide the scheme per <VirtualHost> or server {} block, so an http-only
	// name in a file that also holds an https block is not tagged https (a
	// fetch that then fails would hide the site). Names outside any block
	// (LiteSpeed vhdomain, bare includes) use the file-level heuristic.
	blocks, rest := vhostBlocks(text)
	for _, b := range blocks {
		for _, l := range b.listens {
			if l.reach == exact {
				w.claims = append(w.claims, l)
			}
		}
		for _, name := range parseVHostNames(b.text) {
			add(name, b.siteBlock)
		}
	}
	scheme := "http"
	lower := strings.ToLower(text)
	if strings.Contains(lower, "<virtualhost") && strings.Contains(lower, ":443") || strings.Contains(lower, "listen 443") || strings.Contains(lower, "ssl on") || strings.Contains(lower, "ssl_certificate") {
		scheme = "https"
	}
	for _, name := range parseVHostNames(rest) {
		add(name, siteBlock{scheme: scheme})
	}
}

// parseListen reads the arguments of one nginx listen directive, or one
// address of an Apache <VirtualHost>.
func parseListen(args []string, apache bool) listenAddr {
	a := strings.ToLower(strings.Trim(args[0], `"'<>;`))
	if strings.HasPrefix(a, "unix:") {
		return listenAddr{reach: elsewhere}
	}
	l := listenAddr{port: listenPort(a), reach: shared}
	if sys.ValidPort(a) {
		return l // a bare port: every address
	}
	host := a
	if strings.HasPrefix(a, "[") {
		host, _, _ = strings.Cut(a[1:], "]")
	} else if i := strings.LastIndex(a, ":"); i >= 0 {
		host = a[:i]
	}
	if host == "localhost" {
		l.reach = exact
	} else if ip, err := netip.ParseAddr(host); err == nil {
		if l.port == "" && !apache {
			l.port = "80" // nginx: an address without a port means port 80
		}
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

// vhostBlocks splits a web server configuration into its Apache
// <VirtualHost> blocks and nginx server {} blocks, each with the scheme its
// own directives imply (a :443 or ssl listener, SSLEngine on, ssl on or an
// ssl_certificate), and returns the text outside every block.
func vhostBlocks(text string) ([]vhostBlock, string) {
	var blocks []vhostBlock
	var rest, body strings.Builder
	var cur siteBlock
	depth := 0 // nginx brace depth inside a server block
	inApache, inNginx := false, false
	flush := func() {
		blocks = append(blocks, vhostBlock{siteBlock: cur, text: body.String()})
		body.Reset()
	}
	for _, raw := range strings.Split(unfoldServerLines(text), "\n") {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		lower := strings.ToLower(line)
		switch {
		case !inApache && !inNginx && strings.HasPrefix(lower, "<virtualhost"):
			inApache = true
			cur = siteBlock{scheme: "http"}
			if strings.Contains(lower, ":443") {
				cur.scheme = "https"
			}
			if f := strings.Fields(strings.TrimSuffix(line, ">")); len(f) > 1 {
				for _, a := range f[1:] {
					cur.listens = append(cur.listens, parseListen([]string{a}, true))
				}
			}
			body.WriteString(raw + "\n")
			continue
		case inApache:
			body.WriteString(raw + "\n")
			if strings.HasPrefix(lower, "sslengine") && strings.Contains(lower, "on") {
				cur.scheme = "https"
			}
			if strings.HasPrefix(lower, "</virtualhost") {
				inApache = false
				flush()
			}
			continue
		case !inApache && !inNginx && (lower == "server {" || lower == "server{" || strings.HasPrefix(lower, "server ") && strings.HasSuffix(lower, "{")):
			inNginx = true
			cur = siteBlock{scheme: "http"}
			depth = 1
			body.WriteString(raw + "\n")
			continue
		case inNginx:
			body.WriteString(raw + "\n")
			if f := strings.Fields(strings.TrimSuffix(lower, ";")); len(f) > 1 && f[0] == "listen" {
				l := parseListen(f[1:], false)
				if strings.Contains(lower, "443") || strings.Contains(lower, " ssl") {
					l.tls = true
					cur.scheme = "https"
				}
				cur.listens = append(cur.listens, l)
			} else if strings.HasPrefix(lower, "ssl on") || strings.HasPrefix(lower, "ssl_certificate ") {
				// TLS on every listen address, whether or not one says so.
				cur.scheme = "https"
			}
			depth += strings.Count(line, "{") - strings.Count(line, "}")
			if depth <= 0 {
				inNginx = false
				flush()
			}
			continue
		}
		rest.WriteString(raw + "\n")
	}
	if body.Len() > 0 { // unterminated block: judge what was seen
		flush()
	}
	return blocks, rest.String()
}
