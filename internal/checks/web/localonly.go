package web

import (
	"context"
	"net/netip"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// The scan requests every page from 127.0.0.1, so a page that answers may
// still be closed to every other machine. siteLocalOnly decides that from
// the web server configuration, and it is strict on purpose: it answers
// true only when the configuration that serves the probed port and path
// can be read in full and lets loopback clients in and nobody else, in
// every server block or virtual host on that port, whatever address or
// name it carries (another block on the port can take the same path for a
// different address or Host header). Anything it cannot decide (a regular
// expression location, a rewrite, a conditional block, an include that was
// not followed, a module that rewrites the client address) counts as not
// local-only, so the check fails as it would have without this test. It
// cannot see a proxy or tunnel in front of the server that makes every
// client look local, and it does not read .htaccess files.

// siteLocalOnly reports whether path on the port of site st is limited to
// loopback clients, with the restricting directives as evidence. The port
// must be found in the nginx or Apache configuration read from the server's
// own main file; when both servers hold it, both must restrict it.
func siteLocalOnly(ctx context.Context, s sys.System, st Site, path string) (string, bool) {
	var evidence []string
	for _, k := range []serverKind{nginxKind, apacheKind} {
		c := readServerConf(ctx, s, k)
		if !c.Found {
			continue
		}
		if !c.Complete || c.Outside {
			return "", false // the part that was not read may serve the path
		}
		var ev []string
		var served, ok bool
		if k.name == nginxKind.name {
			ev, served, ok = ngxSiteLocalOnly(c, st, path)
		} else {
			ev, served, ok = apacheLocalOnly(c, st, path)
		}
		if served && !ok {
			return "", false
		}
		evidence = append(evidence, ev...)
	}
	return strings.Join(evidence, "; "), len(evidence) > 0
}

// apachePartialLoopback matches the partial address forms Apache accepts
// for the 127.0.0.0/8 network: "127", "127.0", "127.0.0" with an optional
// trailing dot.
var apachePartialLoopback = regexp.MustCompile(`^127(\.[0-9]{1,3}){0,2}\.?$`)

// loopbackOnly reports whether an access-list value names loopback
// addresses and nothing else: an address or network inside 127.0.0.0/8
// (prefix length 8 or longer), or ::1. Apache also takes "localhost" and
// partial addresses.
func loopbackOnly(v string, apache bool) bool {
	v = strings.ToLower(strings.Trim(v, `"'`))
	if apache && (v == "localhost" || apachePartialLoopback.MatchString(v)) {
		return true
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		a := p.Addr()
		if a.Is4() {
			return a.IsLoopback() && p.Bits() >= 8
		}
		return a == netip.IPv6Loopback() && p.Bits() == 128
	}
	a, err := netip.ParseAddr(v)
	return err == nil && (a.Is4() && a.IsLoopback() || a == netip.IPv6Loopback())
}

// listenOnPort reports whether a listen or <VirtualHost> address may take
// requests on port, whatever address it is bound to. An address without a
// port, a wildcard port and a port this parser cannot read (a range) all
// count; a Unix socket does not.
func listenOnPort(addr, port string) bool {
	addr = strings.ToLower(strings.Trim(addr, `"'<>`))
	if strings.HasPrefix(addr, "unix:") {
		return false
	}
	p := ""
	if i := strings.LastIndex(addr, ":"); i >= 0 && !strings.HasSuffix(addr, "]") {
		p = addr[i+1:]
	} else if sys.ValidPort(addr) {
		p = addr
	}
	return p == "" || p == port || !sys.ValidPort(p)
}

// listenLoopback reports whether a listen, Listen or <VirtualHost> address
// is bound to a literal loopback address (inside 127.0.0.0/8, or ::1). A
// name such as localhost is not taken on trust, and a bare port or a
// wildcard is not loopback.
func listenLoopback(addr string) bool {
	addr = strings.ToLower(strings.Trim(addr, `"'<>`))
	host := addr
	if strings.HasPrefix(addr, "[") {
		host = addr[1:]
		if i := strings.Index(host, "]"); i >= 0 {
			host = host[:i]
		}
	} else if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = addr[:i]
	}
	a, err := netip.ParseAddr(host)
	return err == nil && (a.Is4() && a.IsLoopback() || a == netip.IPv6Loopback())
}

// loopbackBound reports whether every address in addrs that takes port is
// a loopback address, and at least one does. A block bound that way cannot
// be reached from another machine, whatever its access rules say.
func loopbackBound(addrs []string, port string) bool {
	n := 0
	for _, a := range addrs {
		if !listenOnPort(a, port) {
			continue
		}
		if !listenLoopback(a) {
			return false
		}
		n++
	}
	return n > 0
}

// ---------- nginx ----------

// ngxOnPort reports whether a server block listens on port, on any address
// and under any name. A block without a listen line listens on port 80 (or
// 8000 when nginx does not run as root).
func ngxOnPort(srv *ngxNode, port string) bool {
	listens := srv.own("listen")
	if len(listens) == 0 {
		return port == "80" || port == "8000"
	}
	for _, l := range listens {
		if listenOnPort(l.arg(0), port) {
			return true
		}
	}
	return false
}

// ngxSiteLocalOnly judges path on the port of site st. served is false when
// no server block listens on that port. Every server block on the port must
// limit the path to loopback clients itself, because nginx picks the block
// by the address and Host header of the request: a block for another name,
// a default server or a block bound to a public address answers the same
// path for a client that asks for it. A block whose every listen address on
// the port is a loopback address is local-only by construction. Client
// address rewriting (the realip module) anywhere means the allow lines do
// not see the real peer.
func ngxSiteLocalOnly(c serverConf, st Site, path string) (ev []string, served, ok bool) {
	byRules := false // a block was judged by its allow and deny lines
	for _, srv := range c.ngxServers() {
		if !ngxOnPort(srv, st.Port) {
			continue
		}
		served = true
		var addrs []string
		for _, l := range srv.own("listen") {
			addrs = append(addrs, l.arg(0))
		}
		if loopbackBound(addrs, st.Port) {
			// Another block that takes the port on a wider address is
			// judged on its own in this loop.
			ev = append(ev, ngxLabel(srv)+" (bound to a loopback address only)")
			continue
		}
		byRules = true
		e, ok := ngxLocalOnly(srv, path)
		if !ok {
			return nil, true, false
		}
		ev = append(ev, e)
	}
	if byRules && (c.anyValue("set_real_ip_from") || c.anyValue("real_ip_header")) {
		return nil, served, false
	}
	return ev, served, served
}

// ngxLocation splits the arguments of a location block into its modifier
// ("", "=", "^~", "~", "~*" or "@") and pattern. ok is false for a form
// this parser does not know.
func ngxLocation(l *ngxNode) (mod, pat string, ok bool) {
	switch len(l.Args) {
	case 1:
		a := l.Args[0]
		for _, m := range []string{"^~", "~*", "~", "=", "@"} {
			if strings.HasPrefix(a, m) {
				return m, a[len(m):], true
			}
		}
		return "", a, true
	case 2:
		switch l.Args[0] {
		case "=", "^~", "~", "~*":
			return l.Args[0], l.Args[1], true
		}
	}
	return "", "", false
}

// ngxLocalOnly judges the location nginx selects for path in one server
// block. An exact (=) location covers that one path only, so the location
// that takes the path with anything appended (and the path itself in a
// form the exact match misses) must be local-only as well, unless no
// location takes it and the server level cannot hand it to a backend.
func ngxLocalOnly(srv *ngxNode, path string) (string, bool) {
	sel, ok := ngxSelect(srv, path, false)
	if !ok {
		return "", false
	}
	ev, ok := ngxAccessLocal(sel)
	if !ok {
		return "", false
	}
	if mod, _, _ := ngxLocation(sel); sel != srv && mod == "=" {
		for _, p := range []string{path, path + "/"} {
			next, ok := ngxSelect(srv, p, true)
			if !ok {
				return "", false
			}
			if next == srv && len(srv.own("try_files")) == 0 && !ngxErrorPage(srv, "404") {
				continue
			}
			if _, ok := ngxAccessLocal(next); !ok {
				return "", false
			}
		}
	}
	return ev, true
}

// ngxErrorPage reports whether an error_page line in b or a level above it
// names code. Such a line sends the refused or missing request on to
// another location, which may answer it.
func ngxErrorPage(b *ngxNode, code string) bool {
	for ; b != nil; b = b.Parent {
		for _, d := range b.own("error_page") {
			for i := 0; i+1 < len(d.Args); i++ {
				if d.Args[i] == code {
					return true
				}
			}
		}
	}
	return false
}

// ngxSelect returns the block whose access rules decide path in one server
// block: the exact (=) location unless skipExact is set, otherwise the
// longest prefix location, otherwise the server block itself. ok is false
// when the choice cannot be decided: a regular expression location could
// take the request, a rewrite or return runs first, or the chosen location
// holds a nested block.
func ngxSelect(srv *ngxNode, path string, skipExact bool) (*ngxNode, bool) {
	var exact, best *ngxNode
	bestLen, bestMod := -1, ""
	var regexes []*ngxNode
	for _, c := range srv.Children {
		switch c.Name {
		case "rewrite", "return":
			return nil, false // the request may never reach the location
		case "if":
			if len(c.find("rewrite")) > 0 {
				return nil, false
			}
		case "location":
			mod, pat, ok := ngxLocation(c)
			switch {
			case !ok:
				return nil, false
			case mod == "=":
				if pat == path && exact == nil && !skipExact {
					exact = c
				}
			case mod == "~" || mod == "~*":
				regexes = append(regexes, c)
			case mod == "@":
			case strings.HasPrefix(path, pat) && len(pat) > bestLen:
				best, bestLen, bestMod = c, len(pat), mod
			}
		}
	}
	sel := exact
	if sel == nil {
		if bestMod != "^~" {
			for _, r := range regexes {
				mod, pat, _ := ngxLocation(r)
				if mod == "~*" {
					pat = "(?i)" + pat
				}
				if re, err := regexp.Compile(pat); err != nil || re.MatchString(path) {
					return nil, false
				}
			}
		}
		sel = best
	}
	if sel == nil {
		return srv, true // no location takes the path: the server level decides
	}
	for _, c := range sel.Children {
		// A nested location, if or limit_except block, a rewrite or a
		// return (which answers before the access rules run) leaves the
		// outcome undecided.
		if c.Block || c.Name == "rewrite" || c.Name == "return" {
			return nil, false
		}
	}
	return sel, true
}

// ngxAccessLocal reports whether the access rules that apply in sel let in
// loopback clients only: allow lines with loopback values followed by deny
// all, with no satisfy any and no error_page for 403 (which would hand the
// refused request to another location). Lua code at any of those levels
// (access_by_lua_file, rewrite_by_lua and the like) can admit, answer or
// redirect a request by its own logic, so it leaves the outcome undecided.
func ngxAccessLocal(sel *ngxNode) (string, bool) {
	if ngxErrorPage(sel, "403") {
		return "", false
	}
	for b := sel; b != nil; b = b.Parent {
		for _, c := range b.Children {
			if strings.Contains(c.Name, "_by_lua") {
				return "", false
			}
		}
		for _, d := range b.own("satisfy") {
			if strings.EqualFold(d.arg(0), "any") {
				return "", false
			}
		}
	}
	// allow and deny are inherited as one list from the nearest level that
	// sets either.
	var rules []*ngxNode
	for b := sel; b != nil && len(rules) == 0; b = b.Parent {
		for _, c := range b.Children {
			if c.Name == "allow" || c.Name == "deny" {
				rules = append(rules, c)
			}
		}
	}
	lastAllow, denyAll := -1, -1
	var ev []string
	for i, r := range rules {
		ev = append(ev, r.raw()+";")
		switch {
		case r.Name == "allow":
			if !loopbackOnly(r.arg(0), false) {
				return "", false
			}
			lastAllow = i
		case strings.EqualFold(r.arg(0), "all"):
			denyAll = i
		}
	}
	if lastAllow < 0 || denyAll < lastAllow {
		return "", false
	}
	return ngxLabel(sel) + " { " + strings.Join(ev, " ") + " }", true
}

// ---------- Apache ----------

// apaSection is one <Location>, <LocationMatch> or <If> section.
type apaSection struct {
	vhost   int  // index of the enclosing <VirtualHost>, or -1
	certain bool // a plain <Location> outside every conditional container
	regex   bool
	pattern string
	file    string
	raw     string
	lines   []confLine
	unknown bool // holds a container this parser does not judge
}

type apaVhost struct {
	addrs, names []string
}

// apaOpen splits an opening tag such as `<Location "/x">` into its
// lower-case name and arguments.
func apaOpen(raw string) (string, []string) {
	f := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(raw), "<"), ">"))
	if len(f) == 0 {
		return "", nil
	}
	for i := 1; i < len(f); i++ {
		f[i] = strings.Trim(f[i], `"'`)
	}
	return strings.ToLower(f[0]), f[1:]
}

// apaSections reads the flat Apache directive list into its virtual hosts
// and the sections that can decide access to a URL path. An <IfModule>
// container is transparent (its content applies) only when an earlier
// LoadModule line outside every conditional container loads the module it
// names, as the stock status.conf of Debian and the virtual hosts certbot
// writes rely on. A negated <IfModule !x>, an <IfDefine> and any other
// conditional container stay undecided: a section inside one can widen
// access but is never taken as the restriction.
func apaSections(c serverConf) ([]apaVhost, []*apaSection) {
	var vhosts []apaVhost
	var secs []*apaSection
	var stack []string
	var cur *apaSection
	curDepth, vhost, cond := 0, -1, 0
	loaded := map[string]bool{}
	for _, l := range c.Lines {
		switch {
		case l.Key == "loadmodule":
			// LoadModule status_module modules/mod_status.so
			if f := strings.Fields(strings.ToLower(l.Value)); len(f) == 2 && cond == 0 && cur == nil {
				loaded[f[0]] = true
				file := strings.Trim(f[1], `"'`)
				loaded[strings.TrimSuffix(file[strings.LastIndex(file, "/")+1:], ".so")+".c"] = true
			}
		case strings.HasPrefix(l.Key, "</"):
			if len(stack) == 0 {
				continue
			}
			name := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			switch {
			case cur != nil && len(stack) < curDepth:
				cur = nil
			case name == "virtualhost":
				vhost = -1
			case name == "cond":
				cond--
			}
		case strings.HasPrefix(l.Key, "<"):
			name, args := apaOpen(l.Raw)
			switch {
			case cur != nil:
				if name != "requireany" && name != "requireall" {
					cur.unknown = true
				}
			case name == "virtualhost":
				vhosts = append(vhosts, apaVhost{addrs: args})
				vhost = len(vhosts) - 1
			case name == "location" || name == "locationmatch" || name == "if" || name == "elseif" || name == "else":
				cur = &apaSection{vhost: vhost, file: l.File, raw: l.Raw, certain: name == "location" && cond == 0}
				switch {
				case name == "location" && len(args) == 1:
					cur.pattern = args[0]
				case len(args) > 0 && (name == "locationmatch" || args[0] == "~"):
					cur.regex, cur.pattern = true, args[len(args)-1]
				default:
					cur.unknown = true
				}
				if strings.ContainsAny(cur.pattern, "*?[") && !cur.regex {
					cur.unknown = true
				}
				secs = append(secs, cur)
				curDepth = len(stack) + 1
			case name == "ifmodule" && len(args) == 1 && loaded[strings.ToLower(args[0])]:
			default:
				name = "cond"
				cond++
			}
			stack = append(stack, name)
		case cur != nil:
			cur.lines = append(cur.lines, l)
		case vhost >= 0 && (l.Key == "servername" || l.Key == "serveralias"):
			for _, n := range strings.Fields(l.Value) {
				n = strings.ToLower(strings.Trim(n, `"'`))
				if i := strings.Index(n, ":"); i > 0 {
					n = n[:i]
				}
				vhosts[vhost].names = append(vhosts[vhost].names, n)
			}
		}
	}
	return vhosts, secs
}

// matches reports whether the section covers path: "yes", "no", or "maybe"
// for a regular expression or condition this parser cannot rule out.
func (sec *apaSection) matches(path string) string {
	switch {
	case sec.unknown && sec.pattern == "":
		return "maybe"
	case sec.regex:
		if re, err := regexp.Compile(sec.pattern); err == nil && !re.MatchString(path) {
			return "no"
		}
		return "maybe"
	case sec.unknown:
		return "maybe"
	case strings.HasSuffix(sec.pattern, "/"):
		if strings.HasPrefix(path, sec.pattern) {
			return "yes"
		}
	case path == sec.pattern || strings.HasPrefix(path, sec.pattern+"/"):
		return "yes"
	}
	return "no"
}

// access judges the access directives of one section. has is false when
// the section sets none; local is true when they let in loopback clients
// only: Require local, Require ip or Require host with loopback values
// alone, or the 2.2-style Order, Allow and Deny lines to the same effect.
func (sec *apaSection) access() (has, local bool, ev string) {
	var requires, allows int
	bad, denyAll, legacy := sec.unknown, false, false
	order := "deny,allow" // the mod_access_compat default
	for _, l := range sec.lines {
		f := strings.Fields(strings.ToLower(l.Value))
		switch l.Key {
		case "require":
			requires++
			ev = l.Raw
			switch {
			case len(f) == 1 && f[0] == "local", len(f) == 2 && f[0] == "all" && f[1] == "denied":
			case len(f) > 1 && (f[0] == "ip" || f[0] == "host"):
				for _, v := range f[1:] {
					bad = bad || !loopbackOnly(v, true) || f[0] == "host" && strings.Trim(v, `"'`) != "localhost"
				}
			default:
				bad = true
			}
		case "order":
			legacy = true
			order = strings.Join(f, "")
		case "allow":
			legacy = true
			allows++
			ev = l.Raw
			if len(f) < 2 || f[0] != "from" {
				bad = true
				continue
			}
			for _, v := range f[1:] {
				bad = bad || !loopbackOnly(v, true)
			}
		case "deny":
			legacy = true
			denyAll = denyAll || len(f) == 2 && f[0] == "from" && f[1] == "all"
		case "satisfy", "authmerging":
			has, bad = true, true
		}
	}
	has = has || requires > 0 || legacy
	switch {
	case bad || requires > 0 && legacy:
		return has, false, ""
	case requires > 0:
		return true, true, ev
	case allows > 0 && (order == "allow,deny" || order == "deny,allow" && denyAll):
		return true, true, ev
	}
	return has, false, ""
}

// apacheLocalOnly judges path on the port of site st. served is false when
// no virtual host and no Listen line is on that port. Every virtual host on
// the port, whatever its address or name, must limit the path itself,
// because Apache picks the virtual host by the address and Host header of
// the request (and the first one on the port takes names no other claims).
// The main server is judged as one more host, by the sections outside every
// virtual host, when a Listen line takes the port and no virtual host on it
// is * or _default_. A virtual host, or the main server, whose every
// address on the port is a loopback address is local-only by construction.
// For each of the others,
// every section that covers the path, in the main configuration or in that
// virtual host, must be local-only when it sets access rules at all, and at
// least one plain <Location> section must be. Client address rewriting
// (mod_remoteip), a macro (Use), Satisfy Any and an ErrorDocument for 403
// leave the outcome undecided.
func apacheLocalOnly(c serverConf, st Site, path string) (ev []string, served, ok bool) {
	vhosts, secs := apaSections(c)
	var on []int // virtual hosts to judge by their sections; -1 is the main server
	wildcard := false
	for i, v := range vhosts {
		taken := false
		for _, a := range v.addrs {
			if !listenOnPort(a, st.Port) {
				continue
			}
			taken = true
			host := strings.ToLower(a)
			if j := strings.LastIndex(host, ":"); j >= 0 && !strings.HasSuffix(host, "]") {
				host = host[:j]
			}
			wildcard = wildcard || host == "*" || host == "_default_"
		}
		switch {
		case !taken:
		case loopbackBound(v.addrs, st.Port):
			served = true
			ev = append(ev, "<VirtualHost "+strings.Join(v.addrs, " ")+"> (bound to a loopback address only)")
		default:
			on = append(on, i)
		}
	}
	// The main server answers on the port for every Listen address that no
	// virtual host claims, so it is one more host unless a virtual host on
	// the port takes every address (* or _default_).
	var listens []string
	for _, l := range c.directive("listen") {
		if f := strings.Fields(l.Value); len(f) > 0 && listenOnPort(f[0], st.Port) {
			listens = append(listens, f[0])
		}
	}
	if len(listens) > 0 && !wildcard {
		if loopbackBound(listens, st.Port) {
			served = true
			ev = append(ev, "Listen "+strings.Join(listens, ", ")+" (main server bound to a loopback address only)")
		} else {
			on = append(on, -1)
		}
	}
	if len(on) == 0 {
		return ev, served, served
	}
	for _, l := range c.Lines {
		v := strings.ToLower(l.Value)
		if strings.HasPrefix(l.Key, "remoteip") || l.Key == "use" || l.Key == "satisfy" && strings.HasPrefix(v, "any") ||
			l.Key == "errordocument" && strings.HasPrefix(v, "403") {
			return nil, true, false
		}
	}
	for _, i := range on {
		found := ""
		for _, sec := range secs {
			m := sec.matches(path)
			if sec.vhost != -1 && sec.vhost != i || m == "no" {
				continue
			}
			has, local, secEv := sec.access()
			if !has {
				continue
			}
			if !local {
				return nil, true, false
			}
			if m == "yes" && sec.certain {
				found = sec.file + ": " + sec.raw + " " + secEv
			}
		}
		if found == "" {
			return nil, true, false
		}
		if len(ev) == 0 || ev[len(ev)-1] != found {
			ev = append(ev, found)
		}
	}
	return ev, true, true
}
