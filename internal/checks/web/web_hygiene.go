package web

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Configuration checks for the Host header a proxy passes on, for logging
// in nginx and Apache, and for a few nginx choices worth a review.
// Detection only: files are read, nothing is requested, changed or reloaded.

var (
	refNginxLog     = check.Ref{Title: "nginx documentation, ngx_http_log_module (access_log)", URL: "https://nginx.org/en/docs/http/ngx_http_log_module.html"}
	refNginxErrLog  = check.Ref{Title: "nginx documentation, error_log directive", URL: "https://nginx.org/en/docs/ngx_core_module.html#error_log"}
	refNginxDebug   = check.Ref{Title: "nginx documentation, A Debugging Log", URL: "https://nginx.org/en/docs/debugging_log.html"}
	refLoggingCS    = check.Ref{Title: "OWASP Logging Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html"}
	refApacheLogCfg = check.Ref{Title: "Apache HTTP Server, mod_log_config", URL: "https://httpd.apache.org/docs/2.4/mod/mod_log_config.html"}
)

// ngxLogDropped reports a log target that keeps nothing.
func ngxLogDropped(v string) bool { return strings.EqualFold(v, "off") || v == "/dev/null" }

// ngxAccessLogGone returns the directive that leaves b without an access
// log, or nil. off cancels every access_log on its level.
func ngxAccessLogGone(b *ngxNode) *ngxNode {
	var gone *ngxNode
	kept := false
	for _, l := range b.effective("access_log") {
		if ngxLogDropped(l.arg(0)) {
			gone = l
		} else {
			kept = true
		}
	}
	if gone == nil || kept && !strings.EqualFold(gone.arg(0), "off") {
		return nil
	}
	return gone
}

// ngxSiteLogGone returns the directive that leaves the site of srv without
// an access log, or nil. Requests no other location takes belong to location
// /, or to the server block when there is none. When those are not recorded
// but another location is, the owner chose what to record, unless location /
// hands its requests to an application.
func ngxSiteLogGone(srv *ngxNode) *ngxNode {
	root := srv
	for _, loc := range srv.own("location") {
		if p, ok := ngxPrefixLocation(loc); ok && p == "/" {
			root = loc
		}
	}
	gone := ngxAccessLogGone(root)
	if gone == nil || len(root.own("return")) > 0 {
		return nil
	}
	if root != srv && ngxPassesUpstream(root) {
		return gone
	}
	for _, loc := range srv.find("location") {
		if loc != root && ngxAccessLogGone(loc) == nil {
			return nil
		}
	}
	return gone
}

func ngxLogFindings(c serverConf) []string {
	var bad []string
	for _, srv := range c.ngxServers() {
		if ngxLocalServer(srv) || len(srv.own("return")) > 0 || ngxUnder(srv, "stream") {
			continue
		}
		if l := ngxSiteLogGone(srv); l != nil {
			where := " is in effect"
			if l.Parent.Name == "location" {
				where += " in " + l.Parent.raw() + ", which takes every request no other location does"
			}
			bad = append(bad, ngxLabel(srv)+": "+l.raw()+where)
		}
	}
	c.tree.walk(func(n *ngxNode) {
		if n.Name != "error_log" {
			return
		}
		wide := n.Parent.Name == "http" || n.Parent.Name == "server" || n.Parent.Name == "(main)"
		switch {
		case strings.EqualFold(n.arg(0), "off"):
			bad = append(bad, n.File+": "+n.raw()+" writes to a file named off")
		case n.arg(0) == "/dev/null" && wide:
			bad = append(bad, n.File+": "+n.raw()+" discards every error")
		default:
			for i := 1; i < len(n.Args); i++ {
				if strings.HasPrefix(strings.ToLower(n.Args[i]), "debug") {
					bad = append(bad, n.File+": "+n.raw()+" records full request details")
					break
				}
			}
		}
	})
	return bad
}

// apacheLogs is what the Apache configuration says about its access log.
type apacheLogs struct {
	silent []string // virtual hosts, or the main server, without a log
	unsure bool     // a macro or an include may add one
}

// readApacheLogs judges each virtual host. Apache uses the logs of the main
// server only for a virtual host that names none itself, whatever file it
// names; GlobalLog serves them all.
func readApacheLogs(c serverConf) apacheLogs {
	type host struct {
		label         string
		own, kept     bool // has a log directive; one of them keeps a log
		unsure        bool
		engine, plain bool // RewriteEngine on; no condition that leaves requests out
		redirect      bool // sends every request elsewhere
	}
	var hosts []*host
	// A part of the configuration that was not read may set the log.
	main := &host{label: "main server", unsure: !c.Complete || c.Outside}
	cur, global, section := main, false, 0
	for _, l := range c.Lines {
		args := apacheArgs(l.Value)
		switch l.Key {
		case "<virtualhost":
			cur, section = &host{label: l.File + ": " + l.Raw, plain: true}, 0
			hosts = append(hosts, cur)
		case "</virtualhost>":
			cur, section = main, 0
		case "<directory", "<directorymatch", "<location", "<locationmatch", "<files", "<filesmatch", "<if", "<elseif", "<else", "<else>", "<limit", "<limitexcept", "<proxy", "<proxymatch":
			section++
		case "</directory>", "</directorymatch>", "</location>", "</locationmatch>", "</files>", "</filesmatch>", "</if>", "</elseif>", "</else>", "</limit>", "</limitexcept>", "</proxy>", "</proxymatch>":
			section--
		case "customlog", "transferlog", "globallog":
			if len(args) > 0 {
				cur.own = true
				if args[0] != "/dev/null" {
					cur.kept = true
					global = global || l.Key == "globallog"
				}
			}
		case "use":
			cur.unsure = true
		case "include", "includeoptional":
			// Each file is read once, so the lines of a snippet that a
			// second virtual host includes are not repeated there. The TLS
			// options file of certbot sets no log.
			if cur != main && !strings.Contains(l.Value, "options-ssl-apache.conf") {
				cur.unsure = true
			}
		case "rewriteengine":
			cur.engine = len(args) > 0 && strings.EqualFold(args[0], "on")
		case "rewritecond":
			cur.plain = cur.plain && apacheAlwaysTrue(cur.label, args)
		case "redirect", "redirectpermanent", "redirecttemp", "redirectmatch", "rewriterule":
			if section == 0 && apacheRedirectsAll(l.Key, args) && (l.Key != "rewriterule" || cur.engine && cur.plain) {
				cur.redirect = true
			}
			if l.Key == "rewriterule" {
				cur.plain = true // conditions belong to the next rule only
			}
		}
	}
	var out apacheLogs
	if global {
		return out
	}
	if len(hosts) == 0 {
		hosts = []*host{main}
	}
	for _, h := range hosts {
		switch {
		case h.kept || h.redirect || !h.own && main.kept:
		case h.unsure || !h.own && main.unsure:
			out.unsure = true
		case h.own:
			out.silent = append(out.silent, h.label+": its only log goes to /dev/null")
		case main.own:
			out.silent = append(out.silent, h.label+": the log of the main server goes to /dev/null")
		default:
			out.silent = append(out.silent, h.label+": no CustomLog, TransferLog or GlobalLog")
		}
	}
	return out
}

// apacheArg matches one argument of an Apache directive, quoted or not.
var apacheArg = regexp.MustCompile(`"([^"]*)"|'([^']*)'|(\S+)`)

func apacheArgs(v string) []string {
	var out []string
	for _, m := range apacheArg.FindAllStringSubmatch(v, -1) {
		out = append(out, m[1]+m[2]+m[3])
	}
	return out
}

// apacheAlwaysTrue reports a RewriteCond that holds for every request of a
// plain HTTP virtual host: it asks for no TLS, or repeats the server name, as
// certbot writes it. A test of the Host header (www or not) is a real choice.
func apacheAlwaysTrue(vhost string, args []string) bool {
	if len(args) < 2 || strings.Contains(vhost, ":443") {
		return false
	}
	switch v := strings.ToLower(args[1]); strings.ToUpper(args[0]) {
	case "%{HTTPS}":
		return v == "off" || v == "=off" || v == "!on" || v == "!=on" || v == "^off$"
	case "%{SERVER_PORT}":
		return v == "80" || v == "=80" || v == "^80$" || v == "!443" || v == "!=443" || v == "!^443$"
	case "%{REQUEST_SCHEME}":
		return v == "http" || v == "=http" || v == "^http$" || v == "!https" || v == "!=https"
	case "%{SERVER_NAME}":
		return strings.HasPrefix(v, "=")
	}
	return false
}

// apacheRedirectsAll reports whether a redirect directive sends every path
// of the site to another address.
func apacheRedirectsAll(key string, args []string) bool {
	if key == "rewriterule" {
		if len(args) < 2 || !matchesEveryPath(args[0]) {
			return false
		}
		t := strings.ToLower(args[1])
		if len(args) > 2 {
			for _, f := range strings.Split(strings.ToLower(strings.Trim(args[2], "[]")), ",") {
				if f = strings.TrimSpace(f); f == "f" || f == "g" || f == "forbidden" || f == "gone" || f == "p" || f == "proxy" {
					return false
				}
				if (f == "r" || f == "redirect" || strings.HasPrefix(f, "r=3") || strings.HasPrefix(f, "r=permanent") || strings.HasPrefix(f, "redirect=")) && t != "-" {
					return true
				}
			}
		}
		return strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://")
	}
	if key != "redirectpermanent" && key != "redirecttemp" && len(args) > 0 {
		switch a := strings.ToLower(args[0]); {
		case a == "permanent" || a == "temp" || a == "seeother" || len(a) == 3 && a[0] == '3':
			args = args[1:]
		}
	}
	if len(args) != 2 {
		return false
	}
	if key == "redirectmatch" {
		return matchesEveryPath(args[0])
	}
	return args[0] == "/"
}

// matchesEveryPath reports whether a regular expression takes any path. A
// pattern Go cannot parse, such as one with look-around, leaves paths out.
func matchesEveryPath(pat string) bool {
	re, err := regexp.Compile(pat)
	if err != nil {
		return false
	}
	for _, p := range []string{"/", "/a", "/index.php", "/a-b/c_d/e.html", "/.well-known/acme-challenge/x"} {
		if !re.MatchString(p) {
			return false
		}
	}
	return true
}

// ngxExternalResolver returns a DNS server of a resolver directive that is
// a public address.
func ngxExternalResolver(r *ngxNode) string {
	for _, a := range r.Args {
		if strings.Contains(a, "=") {
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil {
			ap, err2 := netip.ParseAddrPort(a)
			if err2 != nil {
				if ip, err = netip.ParseAddr(strings.Trim(a, "[]")); err != nil {
					continue // a name: not looked up
				}
			} else {
				ip = ap.Addr()
			}
		}
		if ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
			return ip.String()
		}
	}
	return ""
}

// ngxLeadingVar matches a target host that is one variable, alone or
// followed by a port or another variable.
var ngxLeadingVar = regexp.MustCompile(`^\$(?:\{([A-Za-z0-9_]+)\}|([A-Za-z0-9_]+))(?:$|[:$])`)

// ngxLooksUpHost reports whether nginx resolves the host of a proxy_pass at
// request time: a variable is used and the host is neither an address nor
// the name of an upstream group.
func ngxLooksUpHost(c serverConf, p *ngxNode) bool {
	if !strings.Contains(p.arg(0), "$") {
		return false
	}
	host := ngxAuthority(p.arg(0))
	m := ngxLeadingVar.FindStringSubmatch(host)
	if m == nil {
		return ngxNeedsLookup(c, host)
	}
	values := ngxValuesOf(c, p, m[1]+m[2])
	for _, v := range values {
		if v = ngxAuthority(v); strings.HasPrefix(v, "$") || ngxNeedsLookup(c, v) {
			return true
		}
	}
	return len(values) == 0
}

// ngxValuesOf returns every value a set directive in the server of p, or a
// map, gives the variable called name.
func ngxValuesOf(c serverConf, p *ngxNode, name string) []string {
	var out []string
	named := func(v string) bool { return strings.EqualFold(strings.Trim(v, "${}"), name) }
	if srv := ngxServerOf(p); srv != nil {
		for _, s := range srv.find("set") {
			if named(s.arg(0)) {
				out = append(out, s.arg(1))
			}
		}
	}
	for _, m := range c.tree.find("map") {
		if named(m.arg(1)) {
			for _, e := range m.Children {
				if len(e.Args) == 1 && e.Name != "include" {
					out = append(out, e.arg(0))
				}
			}
		}
	}
	return out
}

// ngxNeedsLookup reports whether the fixed start of host is a DNS name.
func ngxNeedsLookup(c serverConf, host string) bool {
	if i := strings.IndexByte(host, '$'); i > 0 {
		host = host[:i]
	}
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil || strings.EqualFold(host, "unix") {
		return false
	}
	for _, u := range c.tree.find("upstream") {
		if strings.EqualFold(u.arg(0), host) {
			return false
		}
	}
	return true
}

// ngxListenKey normalises a listen address, because the default server is a
// property of address and port together.
func ngxListenKey(a string) string {
	a = strings.ToLower(a)
	if sys.ValidPort(a) {
		return "*:" + a
	}
	return strings.Replace(a, "0.0.0.0:", "*:", 1)
}

func ngxReviewNotes(c serverConf) []string {
	var out []string
	count, decided := map[string]int{}, map[string]bool{}
	for _, srv := range c.ngxServers() {
		if ngxUnder(srv, "stream") {
			continue
		}
		seen := map[string]bool{}
		for _, l := range srv.own("listen") {
			key, tls := ngxListenKey(l.arg(0)), false
			for _, a := range l.Args[min(1, len(l.Args)):] {
				tls = tls || a == "ssl"
				decided[key] = decided[key] || a == "default_server" || a == "default"
			}
			if tls && !seen[key] {
				seen[key] = true
				count[key]++
			}
		}
	}
	var keys []string
	for k, n := range count {
		// Without the whole configuration a missing mark proves nothing.
		if n > 1 && !decided[k] && c.Complete && !c.Outside {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%d TLS server blocks listen on %s and none is marked default_server", count[k], k))
	}
	for _, v := range c.tree.find("valid_referers") {
		none := false
		for _, a := range v.Args {
			none = none || strings.EqualFold(a, "none")
		}
		if !none || !ngxPassesUpstream(v.Parent) {
			continue
		}
		for _, i := range v.Parent.own("if") {
			if strings.Contains(strings.ToLower(strings.Join(i.Args, " ")), "$invalid_referer") {
				out = append(out, ngxLabel(v.Parent)+": "+v.raw()+" admits a request without a Referer header to the application")
				break
			}
		}
	}
	told := map[*ngxNode]bool{}
	for _, p := range c.tree.find("proxy_pass") {
		if !ngxLooksUpHost(c, p) {
			continue
		}
		for _, r := range p.Parent.effective("resolver") {
			if ip := ngxExternalResolver(r); ip != "" && !told[r] {
				told[r] = true
				out = append(out, r.File+": "+r.raw()+" asks a public DNS server for the host in "+p.evidence())
			}
		}
	}
	return out
}

// ngxRawHost matches the Host header as the client wrote it.
var ngxRawHost = regexp.MustCompile(`(?i)\$\{?http_host\b`)

func init() {
	check.Register(&check.Check{
		ID:        "WEB-NGX-016",
		Title:     "nginx Passes the Host Header On Unchecked",
		Domain:    check.DomainWeb,
		Severity:  check.Low,
		Category:  check.CatConfig,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
		Summary:   "A proxied location sends the application the Host header exactly as the client wrote it ($http_host) instead of the host nginx used to choose the site.",
		Rationale: "$host is the name nginx itself worked with: the host of the request line when there is one, otherwise the Host header, in lower case and without the port. $http_host is the raw header. A request can name one site in its request line and another in its Host header, and nginx then serves the first while the application is told the second. An application that builds links, password reset mails or cache keys from the host can be made to use a name the attacker chose. The nginx documentation prefers $host for another reason: a request without a Host header would otherwise pass none on. A comment in the proxy_params file of current Debian packages gives the reason stated here.",
		Detection: "Parses the nginx configuration tree and, for every block with a proxy_pass, applies the proxy_set_header inheritance rule: the nearest level that sets any proxy_set_header. Fails when the Host header in effect there contains $http_host, in upper or lower case. Other headers, such as X-Forwarded-Host, are not judged. No request is sent.",
		Fix:       "Use  proxy_set_header Host $host; , or  proxy_set_header Host $host:$server_port;  when the application needs the port. When the line comes from the packaged file /etc/nginx/proxy_params (Debian 11 and older packages set $http_host there, updated Debian 12 and 13 packages do not), leave that file alone, since a package update may replace it or ask about the change. Take  include proxy_params;  out of the site's own file and write its four proxy_set_header lines there with $host. Adding a second Host line beside the include would send the header twice. Then run nginx -t and reload, and test links and redirects of the application.",
		Verify:    "nginx -T | grep -nE 'proxy_set_header +Host'  should show $host or a fixed name.",
		Refs:      []check.Ref{refNginxProxy, {Title: "OWASP WSTG-INPV-17, Testing for Host Header Injection", URL: "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection/"}},
		Standards: check.Standards{CWE: []string{"CWE-348"}, OWASP: []string{"A02:2025"}, ASVS: []string{"4.1.3"}, WSTG: []string{"WSTG-INPV-17"}, NIST: []string{"SI-10", "CM-6"}, CISTopic: "Reverse proxy request headers"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runNginxTree(ctx, s, "nginx passes the raw Host header of the client to an application", "No proxied location passes the raw Host header", func(c serverConf) (bad, notes []string) {
				told := map[*ngxNode]bool{}
				for _, p := range c.tree.find("proxy_pass") {
					for _, h := range p.Parent.effective("proxy_set_header") {
						if strings.EqualFold(h.arg(0), "host") && ngxRawHost.MatchString(h.arg(1)) && !told[h] {
							told[h] = true
							bad = append(bad, h.File+": "+h.raw()+" (in effect for "+p.evidence()+")")
						}
					}
				}
				return bad, nil
			})
		},
	})

	registerServerRule(serverRule{
		id: "WEB-NGX-017", title: "nginx Logging Turned Off or Left at Debug Level", sev: check.Low, cat: check.CatLogging,
		cvss:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
		summary:   "nginx keeps no access log for a whole site, discards its error log, or writes the error log at debug level.",
		rationale: "The access log is often the only record of who asked for what. Without it a break-in cannot be dated or traced, and tools that block repeated failures have nothing to read. The error log has no off value: error_log off writes to a file named off, so errors end up where nobody looks. Debug level is the opposite problem: it records headers and cookies of each request, which puts session tokens in a file, and it fills the disk.",
		detection: "Parses the nginx configuration tree. For every server block of the http part, takes the access_log in effect for the requests that no other location takes: that of location /, or of the server block when it has no location /, own or inherited. Fails when it is off or /dev/null and no other location keeps a log, and also when such a location / hands its requests to an application, whatever other locations record. Server blocks that listen only on loopback addresses or Unix sockets, and those with a return at server level or in location /, are left out. Another single location with access_log off is normal and passes. Fails too on error_log off at any level, error_log /dev/null in the main, http or server context, and an error_log with a debug level, which nginx honours only when it was built with debug support.",
		fix:       "Remove  access_log off;  from the http or server block, or name a file such as  access_log /var/log/nginx/access.log; . Set  error_log /var/log/nginx/error.log warn; . To hide only noise, keep access_log off in the one location that causes it. Check that logrotate covers the files, then reload.",
		verify:    "nginx -T | grep -nE 'access_log|error_log'  shows a real file for each site, no off at http or server level and no debug.",
		refs:      []check.Ref{refNginxLog, refNginxErrLog, refNginxDebug, refLoggingCS},
		std:       check.Standards{CWE: []string{"CWE-778", "CWE-532"}, OWASP: []string{"A09:2025"}, ASVS: []string{"16.2.5", "16.3.4"}, NIST: []string{"AU-2", "AU-12"}, CISTopic: "Web server access and error logging"},
		kind:      nginxKind,
		evaluate: func(c serverConf) (bool, []string) {
			bad := ngxLogFindings(c)
			return len(bad) > 0, bad
		},
		passMsg: "No site has its access log turned off, and the error log is neither discarded nor at debug level",
	})

	registerServerRule(serverRule{
		id: "WEB-APA-013", title: "Apache Keeps No Access Log", sev: check.Low, cat: check.CatLogging,
		cvss:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
		summary:   "An Apache virtual host has no CustomLog or TransferLog, and the main server sets none for it to use, or the log it has goes to /dev/null.",
		rationale: "Apache writes no access log unless a CustomLog, TransferLog or GlobalLog directive asks for one. A site without one leaves no record of requests, so a break-in cannot be dated or traced, and tools that block repeated failures have nothing to read.",
		detection: "Reads the Apache configuration tree. A CustomLog or TransferLog outside every virtual host serves only the virtual hosts that have no such line themselves, and GlobalLog serves all of them. Fails for every virtual host (and for the main server when there is no virtual host) that ends up without a log, or whose own lines all write to /dev/null. A virtual host that redirects every path is left out: Redirect with the path /, RedirectMatch or RewriteRule with a pattern that takes any path, the latter only without conditions, or with ones that merely ask for plain HTTP or repeat the server name. Where a macro, an include inside the virtual host, or a part of the configuration that was not read may set the log, the result is Incomplete.",
		fix:       "Add  CustomLog ${APACHE_LOG_DIR}/access.log combined  (Debian and Ubuntu) or  CustomLog logs/access_log combined  (RHEL family) to the main server or to each virtual host. Run apachectl configtest, reload, and check that logrotate covers the file.",
		verify:    "grep -rniE '^[[:space:]]*(CustomLog|TransferLog|GlobalLog)' /etc/apache2 /etc/httpd  shows a log for every site.",
		refs:      []check.Ref{refApacheLogCfg, refLoggingCS},
		std:       check.Standards{CWE: []string{"CWE-778"}, OWASP: []string{"A09:2025"}, NIST: []string{"AU-2", "AU-12"}, CISTopic: "Web server access and error logging"},
		kind:      apacheKind,
		evaluate: func(c serverConf) (bool, []string) {
			l := readApacheLogs(c)
			return len(l.silent) > 0, l.silent
		},
		incomplete: func(c serverConf) (bool, string) {
			l := readApacheLogs(c)
			return l.unsure, "No access log was found for a virtual host, but a macro, or an include that was not followed or whose lines cannot be placed, may set one"
		},
		passMsg: "An access log is configured",
	})

	check.Register(&check.Check{
		ID:        "WEB-NGX-018",
		Title:     "nginx Default Server, Referer or Resolver Choice Worth a Review",
		Domain:    check.DomainWeb,
		Severity:  check.Info,
		Category:  check.CatConfig,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		Summary:   "Lists three nginx choices that are often accidental: no marked default server among several TLS sites, a Referer test that admits an empty Referer, and a public DNS server for proxy targets.",
		Rationale: "When several TLS server blocks share an address and port and none is marked default_server, the first one read answers for every unknown name, so an unrelated domain pointed at the machine shows that site and its certificate. A Referer test is weak in any case, since the client writes the header, and with none in valid_referers a request that sends no Referer passes it. When proxy_pass holds a variable, nginx looks the host up while serving the request, and a public DNS server then decides, over an unprotected path, where those requests go; the nginx documentation recommends DNS servers in a trusted local network.",
		Detection: "Parses the nginx configuration tree. Fails when two or more server blocks have a listen line with the same address and port and the ssl parameter, and no listen line for that address and port has default_server. Fails when a block with valid_referers none and an if on $invalid_referer hands requests to an application; the same test on static files only discourages hotlinking and passes. Fails when a proxy_pass contains a variable, its host is neither an address nor an upstream group (a variable is followed to its set lines in the same server block and to a map), and the resolver in effect names a public address. This is informational and does not affect the risk summary.",
		Fix:       "Add a server block with  listen 443 ssl default_server;  and  ssl_reject_handshake on;  so unknown names get no site. Protect actions with authentication and anti-forgery tokens instead of the Referer header. Point resolver at a DNS server on this machine or in your own network, for example  resolver 127.0.0.53; .",
		Verify:    "nginx -T | grep -nE 'default_server|valid_referers|resolver '  shows one default_server for each TLS port and no public DNS address.",
		Refs:      []check.Ref{{Title: "nginx documentation, How nginx Processes a Request", URL: "https://nginx.org/en/docs/http/request_processing.html"}, {Title: "nginx documentation, ngx_http_referer_module", URL: "https://nginx.org/en/docs/http/ngx_http_referer_module.html"}, {Title: "nginx documentation, resolver directive", URL: "https://nginx.org/en/docs/http/ngx_http_core_module.html#resolver"}},
		Standards: check.Standards{CWE: []string{"CWE-1188", "CWE-293"}, OWASP: []string{"A02:2025"}, NIST: []string{"CM-6"}, CISTopic: "Web server default site and name resolution"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runNginxTree(ctx, s, "nginx configuration choices to review", "A default server is marked or not needed, and no Referer or resolver setting needs a review", func(c serverConf) (bad, notes []string) {
				return ngxReviewNotes(c), nil
			})
		},
	})
}
