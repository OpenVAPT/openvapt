package web

import (
	"context"
	"errors"
	"io/fs"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Configuration checks for nginx, Apache and HAProxy that need the nginx
// block tree or look at more than one server: path traversal through alias,
// header injection through $uri, request-smuggling-prone parser settings,
// TLS early data, dropped security headers and open forward proxies.
// Detection only: files are read, nothing is requested, changed or reloaded.

var (
	refNginxPitfalls  = check.Ref{Title: "Detectify Labs, Common Nginx Misconfigurations That Leave Your Web Server Open to Attack", URL: "https://blog.detectify.com/industry-insights/common-nginx-misconfigurations-that-leave-your-web-server-ope-to-attack/"}
	refNginxProxy     = check.Ref{Title: "nginx documentation, ngx_http_proxy_module", URL: "https://nginx.org/en/docs/http/ngx_http_proxy_module.html"}
	refNginxHeaders   = check.Ref{Title: "nginx documentation, ngx_http_headers_module (add_header inheritance)", URL: "https://nginx.org/en/docs/http/ngx_http_headers_module.html"}
	refRFC9112Smuggle = check.Ref{Title: "RFC 9112, HTTP/1.1, section 11.2: Request Smuggling", URL: "https://www.rfc-editor.org/rfc/rfc9112.html#name-request-smuggling"}
	refRFC8470        = check.Ref{Title: "RFC 8470, Using Early Data in HTTP", URL: "https://www.rfc-editor.org/rfc/rfc8470.html"}
	refApacheProxy    = check.Ref{Title: "Apache HTTP Server, mod_proxy: Controlling Access to Your Proxy", URL: "https://httpd.apache.org/docs/2.4/mod/mod_proxy.html#access"}
	refApacheProtoOpt = check.Ref{Title: "Apache HTTP Server, HttpProtocolOptions directive", URL: "https://httpd.apache.org/docs/2.4/mod/core.html#httpprotocoloptions"}
	refHAProxyConf    = check.Ref{Title: "HAProxy Configuration Manual, option accept-unsafe-violations-in-http-request", URL: "https://docs.haproxy.org/3.1/configuration.html"}
)

// haproxyPaths are the HAProxy configuration files read by WEB-NGX-010.
var haproxyPaths = []string{"/etc/haproxy/haproxy.cfg", "/etc/haproxy/conf.d/*.cfg"}

// confSet is the configuration of every web server and proxy found.
type confSet struct {
	nginx, apache serverConf
	haproxy       []confLine // comment-free lines of the HAProxy files
	haproxyOK     bool       // HAProxy files were read completely
	haproxyFound  bool
}

func readConfSet(ctx context.Context, s sys.System, withHAProxy bool) confSet {
	cs := confSet{nginx: readServerConf(ctx, s, nginxKind), apache: readServerConf(ctx, s, apacheKind), haproxyOK: true}
	if !withHAProxy {
		return cs
	}
	for _, pat := range haproxyPaths {
		for _, path := range expand(s, pat) {
			r, err := s.ReadFile(ctx, path)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					cs.haproxyFound, cs.haproxyOK = true, false
				}
				continue
			}
			cs.haproxyFound = true
			cs.haproxyOK = cs.haproxyOK && r.Complete
			for _, line := range strings.Split(string(r.Data), "\n") {
				if i := strings.Index(line, "#"); i >= 0 {
					line = line[:i]
				}
				f := strings.Fields(line)
				if len(f) == 0 {
					continue
				}
				cs.haproxy = append(cs.haproxy, confLine{Key: strings.ToLower(f[0]), Value: strings.ToLower(strings.Join(f[1:], " ")), Raw: strings.Join(f, " "), File: path})
			}
		}
	}
	return cs
}

// runConf is the shared Run body for these checks: Skip when no server in
// scope is installed, Fail on any finding, Incomplete when a configuration
// was present but unreadable, truncated or malformed, otherwise Pass.
func runConf(ctx context.Context, s sys.System, withHAProxy bool, summary, passMsg string, eval func(confSet) (bad, notes []string)) []check.Result {
	cs := readConfSet(ctx, s, withHAProxy)
	var targets []string
	for _, c := range []serverConf{cs.nginx, cs.apache} {
		if c.Found {
			targets = append(targets, c.Paths[0])
		}
	}
	if cs.haproxyFound {
		targets = append(targets, haproxyPaths[0])
	}
	if len(targets) == 0 {
		if cs.nginx.Present {
			return []check.Result{cs.nginx.skip}
		}
		if cs.apache.Present {
			return []check.Result{cs.apache.skip}
		}
		return []check.Result{check.SkipR("web server configuration", "No nginx, Apache or HAProxy configuration found")}
	}
	target := strings.Join(targets, ", ")
	bad, notes := eval(cs)
	if len(bad) > 0 {
		return []check.Result{check.FailR(target, summary, bad...)}
	}
	if (cs.nginx.Found && cs.nginx.unread()) || (cs.apache.Found && !cs.apache.Complete) || !cs.haproxyOK ||
		(!cs.nginx.Found && cs.nginx.Present) || (!cs.apache.Found && cs.apache.Present) {
		return []check.Result{check.IncompleteR(target, "Configuration input was missing, truncated or could not be parsed, or an include was not followed (outside the folders this check reads, unreadable or past the limit); the setting could not be confirmed")}
	}
	return []check.Result{check.PassR(target, passMsg, notes...)}
}

// ngxPrefixLocation reports a plain prefix location (no modifier, or ^~)
// and returns its path.
func ngxPrefixLocation(loc *ngxNode) (string, bool) {
	switch {
	case !loc.Block || loc.Name != "location":
		return "", false
	case len(loc.Args) == 1 && !strings.HasPrefix(loc.Args[0], "@"):
		return loc.Args[0], true
	case len(loc.Args) == 2 && loc.Args[0] == "^~":
		return loc.Args[1], true
	}
	return "", false
}

// ngxURIVar matches the normalised request path variables. They are
// percent-decoded, so an encoded line break in the URL becomes a real one.
// nginx reads variable names without regard to case.
var ngxURIVar = regexp.MustCompile(`(?i)\$\{?(uri|document_uri)\b`)

// ngxHostVar matches the client-supplied host name variables.
var ngxHostVar = regexp.MustCompile(`(?i)\$\{?(http_host|host)\b`)

// securityHeaderNames are the response headers whose loss WEB-NGX-012 reports.
var securityHeaderNames = map[string]bool{"strict-transport-security": true, "content-security-policy": true, "x-frame-options": true,
	"x-content-type-options": true, "referrer-policy": true, "permissions-policy": true, "cross-origin-opener-policy": true, "cross-origin-resource-policy": true}

func init() {
	check.Register(&check.Check{
		ID:        "WEB-NGX-008",
		Title:     "nginx alias Location Without Trailing Slash Allows Path Traversal",
		Domain:    check.DomainWeb,
		Severity:  check.High,
		Category:  check.CatAccess,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "A prefix location whose path does not end with a slash uses an alias that does end with one, so requests can reach files next to the aliased folder.",
		Rationale: "nginx replaces the matched location prefix with the alias path as plain text. When the location has no trailing slash and the alias has one, a request that continues the prefix with dot segments resolves to the parent of the aliased folder. Source code, configuration and backups stored beside a static folder then become downloadable. This well-known mistake is often called off-by-slash.",
		Detection: "Parses the nginx configuration into its block tree and examines every prefix location (no modifier, or ^~) that contains an alias directive. Fails when the location path does not end with / and the alias value does. Regular expression and exact-match locations are not affected and are ignored. No request is sent.",
		Fix:       "End both with a slash, for example  location /assets/ { alias /srv/app/static/; } , or end neither. Then run nginx -t and reload.",
		Verify:    "nginx -T | grep -n -B2 alias  shows every location path and its alias either both ending with / or both without.",
		Refs:      []check.Ref{{Title: "nginx documentation, alias directive", URL: "https://nginx.org/en/docs/http/ngx_http_core_module.html#alias"}, refNginxPitfalls},
		Standards: check.Standards{CWE: []string{"CWE-22"}, OWASP: []string{"A01:2025", "A02:2025"}, WSTG: []string{"WSTG-ATHZ-01"}, NIST: []string{"AC-3", "CM-6"}, CISTopic: "Web server path mapping"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runNginxTree(ctx, s, "A prefix location without a trailing slash uses an alias that ends with one", "Every alias location pairs its trailing slashes", func(c serverConf) (bad, notes []string) {
				for _, loc := range c.tree.find("location") {
					path, ok := ngxPrefixLocation(loc)
					if !ok || strings.HasSuffix(path, "/") {
						continue
					}
					for _, a := range loc.own("alias") {
						if strings.HasSuffix(a.arg(0), "/") {
							bad = append(bad, loc.File+": location "+path+" with alias "+a.arg(0))
						}
					}
				}
				return bad, nil
			})
		},
	})

	check.Register(&check.Check{
		ID:        "WEB-NGX-009",
		Title:     "nginx Uses $uri in a Redirect or Proxy Target, or Turns merge_slashes Off",
		Domain:    check.DomainWeb,
		Severity:  check.Medium,
		Category:  check.CatConfig,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		Summary:   "A return, rewrite or proxy_pass directive builds its target from $uri or $document_uri, or merge_slashes is off.",
		Rationale: "$uri and $document_uri hold the request path after nginx has decoded it. Decoded line breaks placed in a Location header or in a request to a backend let a crafted link add response headers or split the request (CRLF injection), which leads to cache poisoning, cookie setting and cross-site scripting. $request_uri keeps the path as the client sent it and does not have this problem. merge_slashes off makes nginx and the application behind it disagree about which location a path with doubled slashes belongs to, which can bypass access rules written for a location.",
		Detection: "Parses the nginx configuration tree and flags every return and proxy_pass directive whose arguments contain the variable $uri or $document_uri, every rewrite that sends a redirect (the redirect or permanent flag, or a replacement that starts with http://, https:// or $scheme) with one of those variables in the replacement, and every merge_slashes off. Other uses, such as try_files $uri or an internal rewrite, are not affected and are ignored.",
		Fix:       "Use $request_uri in redirects, for example  return 301 https://$host$request_uri; . In proxy_pass give a fixed upstream address and let nginx pass the original path. Remove  merge_slashes off  unless the application truly needs doubled slashes, then reload.",
		Verify:    "nginx -T | grep -nE '(return|rewrite|proxy_pass).*\\$(uri|document_uri)|merge_slashes'  should print nothing.",
		Refs:      []check.Ref{{Title: "nginx documentation, embedded variables ($uri, $request_uri)", URL: "https://nginx.org/en/docs/http/ngx_http_core_module.html#variables"}, {Title: "nginx documentation, merge_slashes directive", URL: "https://nginx.org/en/docs/http/ngx_http_core_module.html#merge_slashes"}, refNginxPitfalls},
		Standards: check.Standards{CWE: []string{"CWE-93", "CWE-113"}, OWASP: []string{"A05:2025", "A02:2025"}, ASVS: []string{"1.2.1"}, WSTG: []string{"WSTG-INPV-15"}, NIST: []string{"SI-10", "CM-6"}, CISTopic: "Web server redirect and proxy target construction"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runNginxTree(ctx, s, "nginx builds a redirect or proxy target from the decoded request path, or does not merge slashes", "No return, rewrite or proxy_pass uses $uri, and merge_slashes is on", func(c serverConf) (bad, notes []string) {
				c.tree.walk(func(n *ngxNode) {
					switch n.Name {
					case "return", "proxy_pass":
						if ngxURIVar.MatchString(strings.Join(n.Args, " ")) {
							bad = append(bad, n.File+": "+n.evidence())
						}
					case "rewrite":
						// An internal rewrite never puts the path into a
						// response header. Only a redirect does.
						if ngxURIVar.MatchString(n.arg(1)) && ngxRedirectingRewrite(n) {
							bad = append(bad, n.File+": "+n.evidence())
						}
					case "merge_slashes":
						if strings.EqualFold(n.arg(0), "off") {
							bad = append(bad, n.File+": "+n.raw())
						}
					}
				})
				return bad, nil
			})
		},
	})

	check.Register(&check.Check{
		ID:        "WEB-NGX-010",
		Title:     "Web Server or Proxy Accepts Malformed HTTP Requests",
		Domain:    check.DomainWeb,
		Severity:  check.Medium,
		Category:  check.CatConfig,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
		Summary:   "nginx, Apache or HAProxy is configured to accept header names or request lines that the HTTP standard rejects, which makes request smuggling more likely.",
		Rationale: "Request smuggling works when a proxy and the server behind it read the same bytes as different requests. Strict parsing at the front is the main defence. nginx underscores_in_headers on and ignore_invalid_headers off pass header names a backend may treat as another header (for example Content_Length), Apache HttpProtocolOptions Unsafe turns off the strict request parsing introduced in 2.4.25, and HAProxy option accept-invalid-http-request (called accept-unsafe-violations-in-http-request in current releases) accepts requests its parser would refuse. Each exists only to keep an old client working and widens what an attacker can send past the proxy.",
		Detection: "Reads the nginx configuration tree for underscores_in_headers on and ignore_invalid_headers off, the Apache configuration tree for HttpProtocolOptions with the Unsafe keyword, and /etc/haproxy/haproxy.cfg with /etc/haproxy/conf.d/*.cfg for option accept-invalid-http-request or option accept-unsafe-violations-in-http-request. No request is sent, malformed or otherwise.",
		Fix:       "Remove the directive so the default strict parsing applies: nginx  underscores_in_headers off;  and  ignore_invalid_headers on; , Apache  HttpProtocolOptions Strict , HAProxy  no option accept-invalid-http-request . Fix the client that needed the exception, then reload.",
		Verify:    "nginx -T | grep -nE 'underscores_in_headers|ignore_invalid_headers' ; grep -rni HttpProtocolOptions /etc/apache2 /etc/httpd ; grep -n 'accept-' /etc/haproxy/haproxy.cfg  should show no permissive setting.",
		Refs:      []check.Ref{refRFC9112Smuggle, {Title: "nginx documentation, underscores_in_headers directive", URL: "https://nginx.org/en/docs/http/ngx_http_core_module.html#underscores_in_headers"}, refApacheProtoOpt, refHAProxyConf},
		Standards: check.Standards{CWE: []string{"CWE-444"}, OWASP: []string{"A02:2025"}, ASVS: []string{"4.2.1"}, WSTG: []string{"WSTG-INPV-15"}, NIST: []string{"SI-10", "SC-7"}, CISTopic: "Web server request parsing strictness"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runConf(ctx, s, true, "A web server or proxy accepts malformed HTTP requests", "No permissive request parsing setting was found", func(cs confSet) (bad, notes []string) {
				for _, l := range cs.nginx.directive("underscores_in_headers") {
					if strings.EqualFold(l.Value, "on") {
						bad = append(bad, l.File+": "+l.Raw)
					}
				}
				for _, l := range cs.nginx.directive("ignore_invalid_headers") {
					if strings.EqualFold(l.Value, "off") {
						bad = append(bad, l.File+": "+l.Raw)
					}
				}
				for _, l := range cs.apache.directive("httpprotocoloptions") {
					for _, w := range strings.Fields(strings.ToLower(l.Value)) {
						if w == "unsafe" {
							bad = append(bad, l.File+": "+l.Raw)
						}
					}
				}
				for _, l := range cs.haproxy {
					if l.Key == "option" && (strings.HasPrefix(l.Value, "accept-invalid-http-request") || strings.HasPrefix(l.Value, "accept-unsafe-violations-in-http-request")) {
						bad = append(bad, l.File+": "+l.Raw)
					}
				}
				return bad, nil
			})
		},
	})

	check.Register(&check.Check{
		ID:        "WEB-NGX-011",
		Title:     "nginx TLS Early Data On Without Telling the Application",
		Domain:    check.DomainWeb,
		Severity:  check.Low,
		Category:  check.CatCrypto,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
		Summary:   "ssl_early_data is on, but a proxied location does not pass the Early-Data header to the application, so replayed requests cannot be recognised.",
		Rationale: "TLS 1.3 early data (0-RTT) lets a returning client send a request in its first flight. That flight has no replay protection: anyone who recorded it can send it again. RFC 8470 has the front server mark such requests with an Early-Data: 1 header so the application can refuse those that change state with status 425. Without the header the application cannot tell, and a recorded order, transfer or other state-changing request can be repeated.",
		Detection: "Parses the nginx configuration tree. For every server block where ssl_early_data on applies (set in the server or inherited from the http block), examines each location that hands requests to an upstream and fails when the headers in effect there do not include Early-Data: proxy_set_header Early-Data for proxy_pass, grpc_set_header for grpc_pass, or an HTTP_EARLY_DATA parameter for fastcgi_pass, uwsgi_pass and scgi_pass. nginx inheritance is applied: a location that sets any proxy_set_header of its own does not inherit those of the server block.",
		Fix:       "Either set  ssl_early_data off;  (the default), or add  proxy_set_header Early-Data $ssl_early_data;  to every proxied location and have the application answer 425 Too Early to state-changing requests that carry Early-Data: 1.",
		Verify:    "nginx -T | grep -nE 'ssl_early_data|Early-Data'  shows the header passed wherever early data is on.",
		Refs:      []check.Ref{{Title: "nginx documentation, ssl_early_data directive", URL: "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_early_data"}, refRFC8470},
		Standards: check.Standards{CWE: []string{"CWE-294"}, OWASP: []string{"A04:2025", "A06:2025"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-8", "SC-23"}, CISTopic: "TLS early data and replay"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runNginxTree(ctx, s, "TLS early data is on and a proxied location does not pass the Early-Data header", "ssl_early_data is off, or every proxied location passes Early-Data", func(c serverConf) (bad, notes []string) {
				for _, srv := range c.ngxServers() {
					if !srv.effectiveOn("ssl_early_data") {
						continue
					}
					upstreams := 0
					judge := func(b *ngxNode) {
						for _, ph := range [][2]string{{"proxy_pass", "proxy_set_header"}, {"grpc_pass", "grpc_set_header"}, {"fastcgi_pass", "fastcgi_param"}, {"uwsgi_pass", "uwsgi_param"}, {"scgi_pass", "scgi_param"}} {
							pass, hdr := ph[0], ph[1]
							if len(b.own(pass)) == 0 {
								continue
							}
							upstreams++
							ok := false
							for _, h := range b.effective(hdr) {
								name := strings.ToLower(h.arg(0))
								ok = ok || name == "early-data" || name == "http_early_data"
							}
							if !ok {
								bad = append(bad, ngxLabel(srv)+": "+b.raw()+" uses "+pass+" without passing Early-Data")
							}
						}
					}
					judge(srv)
					srv.walk(func(n *ngxNode) {
						if n.Block {
							judge(n)
						}
					})
					if upstreams == 0 {
						notes = append(notes, ngxLabel(srv)+": ssl_early_data is on but the server block passes nothing to an upstream; static files are not affected by replay")
					}
				}
				return bad, notes
			})
		},
	})

	check.Register(&check.Check{
		ID:        "WEB-NGX-012",
		Title:     "nginx add_header in a Nested Block Drops Inherited Security Headers",
		Domain:    check.DomainWeb,
		Severity:  check.Low,
		Category:  check.CatWebApp,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
		Summary:   "A block sets an add_header of its own, so the security headers set with add_header on the level above are not sent for it.",
		Rationale: "nginx inherits add_header directives from the level above only when the current level defines none. One add_header in a location, for example for caching, silently removes Strict-Transport-Security, Content-Security-Policy, X-Frame-Options and the other headers set in the server or http block for every response from that location. The home page still shows the headers, so header scans that only look there do not notice.",
		Detection: "Parses the nginx configuration tree and applies the add_header inheritance rule. For every block that has its own add_header directives, compares them with the add_header set it would otherwise inherit, and fails when an inherited security header (Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy) is not repeated. A block where add_header_inherit merge applies (nginx 1.29.3 and later) keeps the inherited headers and passes.",
		Fix:       "Repeat the security headers in the block (an include file with all of them keeps this tidy), or on nginx 1.29.3 and later set  add_header_inherit merge;  in the http block. Then run nginx -t and reload.",
		Verify:    "curl -sI https://<site>/<path in that location> | grep -iE 'strict-transport|content-security|x-frame|x-content-type'  shows the same headers as the home page.",
		Refs:      []check.Ref{refNginxHeaders, refHTTPHeadersCS},
		Standards: check.Standards{CWE: []string{"CWE-1021", "CWE-319"}, OWASP: []string{"A02:2025"}, WSTG: []string{"WSTG-CONF-07"}, NIST: []string{"CM-6", "SC-8"}, CISTopic: "Web server security response headers"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runNginxTree(ctx, s, "A nested block sets add_header and so drops the security headers set above it", "No block drops an inherited security header", func(c serverConf) (bad, notes []string) {
				c.tree.walk(func(b *ngxNode) {
					own := b.own("add_header")
					if !b.Block || len(own) == 0 || b.Parent == nil {
						return
					}
					if d := b.effective("add_header_inherit"); len(d) > 0 && strings.EqualFold(d[len(d)-1].arg(0), "merge") {
						return
					}
					have := map[string]bool{}
					for _, h := range own {
						have[strings.ToLower(h.arg(0))] = true
					}
					var lost []string
					seen := map[string]bool{}
					for _, h := range b.Parent.effective("add_header") {
						name := strings.ToLower(h.arg(0))
						if securityHeaderNames[name] && !have[name] && !seen[name] {
							seen[name] = true
							lost = append(lost, h.arg(0))
						}
					}
					if len(lost) > 0 {
						bad = append(bad, b.File+": "+b.raw()+" sets add_header "+own[0].arg(0)+" and drops inherited "+strings.Join(lost, ", "))
					}
				})
				return bad, nil
			})
		},
	})

	check.Register(&check.Check{
		ID:        "WEB-APA-012",
		Title:     "Web Server Works as an Open Forward Proxy",
		Domain:    check.DomainWeb,
		Severity:  check.High,
		Category:  check.CatNetwork,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
		Summary:   "Apache has ProxyRequests On without an access restriction, or nginx sends requests to whatever host the client names, so anyone can relay traffic through this server.",
		Rationale: "A forward proxy fetches any address its client asks for. Left open, it lets strangers reach services that only this machine can see (cloud metadata addresses, admin panels on loopback, internal databases with web interfaces) and hide abuse of other sites behind this server's address. Apache documents that ProxyRequests must stay off unless the proxy is restricted. nginx becomes the same thing when the host of proxy_pass comes from the Host header or from another value that the client writes: an argument, a cookie, a header or a part of the path.",
		Detection: "Apache: reads the configuration tree for ProxyRequests On and then for a <Proxy> or <ProxyMatch> block that limits clients (a Require directive other than Require all granted, or Deny from all with Allow from); fails when forward proxying is on and no such block exists. nginx: parses the configuration tree and fails on every proxy_pass whose target names its upstream (the host and port part, before the path) with $http_host or $host. It also fails when that part holds an $arg_, $cookie_ or $http_ variable, when the target is a scheme with one slash followed by $request_uri or $uri, or when that part holds a regular expression capture that can match a dot, unless the capture is empty or begins with a slash, or a fixed domain follows it that the capture cannot cut off. Captures from the location or if around the directive and from a regular expression in server_name count; a server_name capture with a fixed domain after it passes, because the name of a site cannot hold a slash. Variable names are compared without regard to case, as nginx does. These further cases are not reported in an internal location, behind deny all or authentication, or where an if in an enclosing block tests the same variable (deny all may also be written as deny 0.0.0.0/0 with deny ::/0); a value that goes through map or set is not judged. A resolver directive in effect is reported as evidence, because with one nginx will look up any name, and without one it still forwards to literal addresses. No proxy request is sent.",
		Fix:       "Apache: set  ProxyRequests Off  (a reverse proxy with ProxyPass does not need it). If a forward proxy is really wanted, limit it:  <Proxy \"*\"> Require ip 192.0.2.0/24 </Proxy> . nginx: give proxy_pass a fixed upstream, for example  proxy_pass http://127.0.0.1:3000; , and pass the host name with  proxy_set_header Host $host;  instead. Where the client must choose, turn its value into a fixed upstream with a map that has a safe default.",
		Verify:    "grep -rni ProxyRequests /etc/apache2 /etc/httpd ; nginx -T | grep -nE 'proxy_pass.*\\$(http_)?host'  should show Off, and no proxy_pass built from the host name. Read every other proxy_pass with a variable before its first path slash as well.",
		Refs:      []check.Ref{refApacheProxy, refNginxProxy, {Title: "OWASP WSTG-INPV-19, Testing for Server-Side Request Forgery", URL: "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/19-Testing_for_Server-Side_Request_Forgery/"}},
		Standards: check.Standards{CWE: []string{"CWE-441", "CWE-918"}, OWASP: []string{"A01:2025", "A02:2025"}, ASVS: []string{"13.2.5"}, WSTG: []string{"WSTG-INPV-19"}, NIST: []string{"SC-7", "AC-4"}, CISTopic: "Web server proxy access control"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return runConf(ctx, s, false, "The web server relays requests to hosts chosen by the client", "No open forward proxy configuration was found", func(cs confSet) (bad, notes []string) {
				bad = append(bad, apacheOpenProxy(cs.apache)...)
				if cs.nginx.tree != nil {
					for _, p := range cs.nginx.tree.find("proxy_pass") {
						ev := p.File + ": " + p.evidence()
						if !ngxHostVar.MatchString(ngxAuthority(p.arg(0))) {
							why := ngxClientHost(p)
							if why == "" {
								continue
							}
							ev += ", " + why
						}
						if r := p.Parent.effective("resolver"); len(r) > 0 {
							ev += " (with " + r[0].raw() + ", any host name is looked up)"
						} else {
							ev += " (no resolver, so literal addresses are still forwarded)"
						}
						bad = append(bad, ev)
					}
				}
				return bad, nil
			})
		},
	})
}

// ngxRedirectingRewrite reports a rewrite that sends a redirect: the
// redirect or permanent flag, or an absolute replacement.
func ngxRedirectingRewrite(n *ngxNode) bool {
	repl, flag := strings.ToLower(n.arg(1)), strings.ToLower(n.arg(2))
	return strings.HasPrefix(repl, "http://") || strings.HasPrefix(repl, "https://") || strings.HasPrefix(repl, "$scheme") || flag == "redirect" || flag == "permanent"
}

// ngxAuthority returns the host and port part of a proxy_pass target: what
// follows "://" up to the next slash. A host variable in the path only
// chooses a folder on a fixed upstream.
func ngxAuthority(target string) string {
	if i := strings.Index(target, "://"); i >= 0 {
		target = target[i+3:]
	}
	if i := strings.IndexByte(target, '/'); i >= 0 {
		target = target[:i]
	}
	return target
}

// runNginxTree runs an nginx-only rule that needs the block tree.
func runNginxTree(ctx context.Context, s sys.System, summary, passMsg string, eval func(serverConf) (bad, notes []string)) []check.Result {
	c := readServerConf(ctx, s, nginxKind)
	if !c.Found {
		return []check.Result{c.skip}
	}
	bad, notes := eval(c)
	if len(bad) > 0 {
		return []check.Result{check.FailR(c.Paths[0], summary, bad...)}
	}
	if c.unread() {
		return []check.Result{check.IncompleteR(c.Paths[0], "Configuration input was truncated or could not be parsed, or an include was not followed (outside the folders this check reads, unreadable or past the limit); the setting could not be confirmed")}
	}
	return []check.Result{check.PassR(c.Paths[0], passMsg, notes...)}
}

// apacheOpenProxy returns evidence when ProxyRequests is On and no <Proxy>
// or <ProxyMatch> block restricts who may use the proxy.
func apacheOpenProxy(c serverConf) []string {
	var on []string
	for _, l := range c.directive("proxyrequests") {
		if strings.EqualFold(strings.TrimSpace(l.Value), "on") {
			on = append(on, l.File+": "+l.Raw)
		}
	}
	if len(on) == 0 {
		return nil
	}
	inProxy, restricted := false, false
	deny, allow := false, false
	for _, l := range c.Lines {
		switch {
		case l.Key == "<proxy" || l.Key == "<proxymatch":
			inProxy, deny, allow = true, false, false
		case l.Key == "</proxy>" || l.Key == "</proxymatch>":
			restricted = restricted || (deny && allow)
			inProxy = false
		case inProxy && l.Key == "require":
			v := strings.ToLower(strings.TrimSpace(l.Value))
			if v != "all granted" {
				restricted = true
			}
		case inProxy && l.Key == "deny":
			deny = deny || strings.Contains(strings.ToLower(l.Value), "from all")
		case inProxy && l.Key == "allow":
			allow = allow || !strings.Contains(strings.ToLower(l.Value), "from all")
		}
	}
	if restricted {
		return nil
	}
	return append(on, "no <Proxy> block limits which clients may use the proxy")
}
