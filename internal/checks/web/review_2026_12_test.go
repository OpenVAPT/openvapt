package web

import (
	"context"
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/sys"
)

// Regression tests for the 2026-12 review fixes and the checks added with
// them.

var reviewIDs = []string{"WEB-NGX-008", "WEB-NGX-009", "WEB-NGX-010", "WEB-NGX-011", "WEB-NGX-012", "WEB-NGX-013", "WEB-APA-012",
	"WEB-HDR-009", "WEB-HDR-010", "WEB-PHP-006", "WEB-EXP-013", "WEB-EXP-014", "WEB-EXP-015", "WEB-EXP-016", "WEB-EXP-017"}

func worst(rs []check.Result) check.Status {
	rank := map[check.Status]int{check.Fail: 4, check.Error: 3, check.Incomplete: 2, check.Pass: 1, check.Skip: 0}
	out := check.Skip
	for _, r := range rs {
		if rank[r.Status] > rank[out] {
			out = r.Status
		}
	}
	return out
}

func TestReviewChecksLabPair(t *testing.T) {
	for _, id := range append([]string{"WEB-HDR-008"}, reviewIDs...) {
		c := check.Get(id)
		if c == nil {
			t.Fatalf("%s not registered", id)
		}
		if got := worst(c.Run(context.Background(), lab.Vulnerable())); got != check.Fail {
			t.Errorf("%s vulnerable: want fail, got %s", id, got)
		}
		rs := c.Run(context.Background(), lab.Hardened())
		if got := worst(rs); got != check.Pass {
			t.Errorf("%s hardened: want pass, got %s %+v", id, got, rs)
		}
		for _, s := range []string{c.Title, c.Summary, c.Rationale, c.Detection, c.Fix, c.Verify} {
			if strings.ContainsAny(s, "–—") || strings.Contains(s, "--") {
				t.Errorf("%s text contains a long dash or double hyphen", id)
			}
		}
		if len(c.Refs) == 0 || !strings.HasPrefix(c.Refs[0].URL, "https://") || len(c.Standards.CWE) == 0 {
			t.Errorf("%s lacks a reference or CWE", id)
		}
	}
}

// ---------- M15: nginx tokenizer, block tree and per-server rules ----------

func ngx(conf string, more ...string) *sys.Fake {
	f := &sys.Fake{Files: map[string]string{"/etc/nginx/nginx.conf": conf}}
	for i := 0; i+1 < len(more); i += 2 {
		f.Files[more[i]] = more[i+1]
	}
	return f
}

func TestNginxTokenizerHonoursQuotes(t *testing.T) {
	c := readServerConf(context.Background(), ngx(`http {
  # a comment with ; and { inside
  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
  add_header X-Note 'a } b { c';
  server { listen 443 ssl; location ~ "^/(a|b){2}$" { return 404; } set $x "${host}#frag"; }
}
`), nginxKind)
	if !c.Complete {
		t.Fatal("a valid configuration must parse completely")
	}
	h := c.directive("add_header")
	if len(h) != 2 || h[0].Value != "Strict-Transport-Security max-age=31536000; includeSubDomains always" {
		t.Fatalf("quoted ';' split a directive: %+v", h)
	}
	if len(c.directive("includesubdomains")) != 0 || len(c.directive("includesubdomains\"")) != 0 {
		t.Error("a bogus directive was produced from the quoted value")
	}
	if got := c.directive("location"); len(got) != 1 || got[0].Value != "~ ^/(a|b){2}$" {
		t.Errorf("quoted regex with braces: %+v", got)
	}
	if got := c.directive("set"); len(got) != 1 || got[0].Value != "$x ${host}#frag" {
		t.Errorf("variable braces and # inside quotes: %+v", got)
	}
	srv := c.ngxServers()
	if len(srv) != 1 || len(srv[0].find("location")) != 1 || srv[0].Parent.Name != "http" {
		t.Errorf("block tree is wrong: %+v", srv)
	}
	for _, broken := range []string{"http { server { listen 80; }\n", "http { add_header X \"unterminated; }\n", "}\n", "http { listen 80 }\n"} {
		if c := readServerConf(context.Background(), ngx(broken), nginxKind); c.Complete {
			t.Errorf("malformed configuration %q must not be Complete", broken)
		}
	}
	// Embedded Lua is skipped, an upstream "server" line is not a server block.
	c = readServerConf(context.Background(), ngx("http { upstream app { server 127.0.0.1:3000; } server { location / { content_by_lua_block { ngx.say(\"}{\") if x then end } } } }\n"), nginxKind)
	if len(c.ngxServers()) != 1 {
		t.Errorf("want one server block, got %d", len(c.ngxServers()))
	}
}

func TestNginxIncludeLandsInItsBlock(t *testing.T) {
	f := ngx("http {\n include snippets/sec.conf;\n server { listen 80; root /a; include snippets/dot.conf; }\n server { listen 81; root /b; }\n}\n",
		"/etc/nginx/snippets/sec.conf", "server_tokens off;\n", "/etc/nginx/snippets/dot.conf", "location ~ /\\. { deny all; }\n")
	r := runOne(t, "WEB-NGX-007", f)
	if r.Status != check.Fail || len(r.Evidence) != 1 || !strings.Contains(r.Evidence[0], "listen 81") {
		t.Fatalf("only the second server block lacks the rule: %s %v", r.Status, r.Evidence)
	}
	// The same snippet included by both server blocks protects both.
	f.Files["/etc/nginx/nginx.conf"] = "http {\n server { listen 80; root /a; include snippets/dot.conf; }\n server { listen 81; root /b; include snippets/dot.conf; }\n}\n"
	if r := runOne(t, "WEB-NGX-007", f); r.Status != check.Pass {
		t.Errorf("a snippet included twice must count twice: %s %v", r.Status, r.Evidence)
	}
}

func TestNginxDotRulePerServer(t *testing.T) {
	for _, tc := range []struct {
		conf string
		want check.Status
	}{
		{"http { server { root /a; location ~ /\\. { deny all; } } server { root /b; } }", check.Fail},                                      // second vhost unprotected
		{"http { server { root /a; location ~ /\\. { deny all; } } server { location / { proxy_pass http://127.0.0.1:1; } } }", check.Pass}, // proxy-only vhost
		{"http { server { root /a; location ~ /\\.ht { deny all; } } }", check.Fail},                                                        // only .ht files
		{"http { server { root /a; location ~ /\\. { access_log off; } } }", check.Fail},                                                    // matches but does not deny
		{"http { server { root /a; location ~* \"/\\.(?!well-known)\" { return 404; } } }", check.Pass},
		{"http { root /srv; server { listen 80; } }", check.Fail}, // inherits root from http
		{"http { root /srv; server { location / { proxy_pass http://127.0.0.1:1; } } }", check.Pass},
	} {
		if r := runOne(t, "WEB-NGX-007", ngx(tc.conf)); r.Status != tc.want {
			t.Errorf("%s: want %s, got %s %v", tc.conf, tc.want, r.Status, r.Evidence)
		}
	}
}

func TestNginxReviewRulesTable(t *testing.T) {
	for _, tc := range []struct {
		id, conf string
		want     check.Status
	}{
		{"WEB-NGX-008", "http { server { location /img { alias /data/img/; } } }", check.Fail},
		{"WEB-NGX-008", "http { server { location ^~ /img { alias /data/img/; } } }", check.Fail},
		{"WEB-NGX-008", "http { server { location /img/ { alias /data/img/; } } }", check.Pass},
		{"WEB-NGX-008", "http { server { location /img { alias /data/img; } } }", check.Pass},
		{"WEB-NGX-008", "http { server { location ~ ^/img(.*)$ { alias /data/img/$1; } location = /f { alias /data/f/; } } }", check.Pass},
		{"WEB-NGX-009", "http { server { return 301 https://$host$uri; } }", check.Fail},
		{"WEB-NGX-009", "http { server { location / { rewrite ^ https://example.test${document_uri} permanent; } } }", check.Fail},
		{"WEB-NGX-009", "http { server { location / { proxy_pass http://127.0.0.1:3000$uri; } } }", check.Fail},
		{"WEB-NGX-009", "http { merge_slashes off; }", check.Fail},
		{"WEB-NGX-009", "http { server { return 301 https://$host$request_uri; location / { try_files $uri $uri/ =404; set $uri_copy 1; } } }", check.Pass},
		{"WEB-NGX-010", "http { underscores_in_headers on; }", check.Fail},
		{"WEB-NGX-010", "http { server { ignore_invalid_headers off; } }", check.Fail},
		{"WEB-NGX-010", "http { underscores_in_headers off; ignore_invalid_headers on; }", check.Pass},
		{"WEB-NGX-011", "http { ssl_early_data on; server { location / { proxy_pass http://127.0.0.1:1; } } }", check.Fail},
		{"WEB-NGX-011", "http { server { ssl_early_data on; proxy_set_header Early-Data $ssl_early_data; location / { proxy_pass http://127.0.0.1:1; proxy_set_header Host $host; } } }", check.Fail}, // the location replaces the inherited headers
		{"WEB-NGX-011", "http { server { ssl_early_data on; proxy_set_header Early-Data $ssl_early_data; location / { proxy_pass http://127.0.0.1:1; } } }", check.Pass},
		{"WEB-NGX-011", "http { ssl_early_data on; server { ssl_early_data off; location / { proxy_pass http://127.0.0.1:1; } } }", check.Pass},
		{"WEB-NGX-011", "http { server { ssl_early_data on; root /srv; } }", check.Pass},
		{"WEB-NGX-012", "http { add_header X-Frame-Options DENY; server { location /a { add_header Cache-Control no-store; } } }", check.Fail},
		{"WEB-NGX-012", "http { server { add_header Content-Security-Policy \"default-src 'self'; object-src 'none'\"; location /a { if ($request_method = POST) { add_header X-A 1; } } } }", check.Fail},
		{"WEB-NGX-012", "http { add_header X-Frame-Options DENY; server { location /a { add_header Cache-Control no-store; add_header X-Frame-Options DENY; } } }", check.Pass},
		{"WEB-NGX-012", "http { add_header_inherit merge; add_header X-Frame-Options DENY; server { location /a { add_header Cache-Control no-store; } } }", check.Pass},
		{"WEB-NGX-012", "http { add_header X-Served-By a; server { location /a { add_header Cache-Control no-store; } } }", check.Pass}, // nothing security-relevant is lost
		{"WEB-APA-012", "http { resolver 127.0.0.53; server { location / { proxy_pass http://$http_host$request_uri; } } }", check.Fail},
		{"WEB-APA-012", "http { server { location / { proxy_pass $scheme://$host; } } }", check.Fail},
		{"WEB-APA-012", "http { server { location / { proxy_pass http://127.0.0.1:3000; proxy_set_header Host $host; } } }", check.Pass},
	} {
		if r := runOne(t, tc.id, ngx(tc.conf)); r.Status != tc.want {
			t.Errorf("%s %s: want %s, got %s %v", tc.id, tc.conf, tc.want, r.Status, r.Evidence)
		}
	}
}

func TestApacheAndHAProxyReviewRules(t *testing.T) {
	apa := func(conf string) *sys.Fake {
		return &sys.Fake{Files: map[string]string{"/etc/apache2/apache2.conf": conf}}
	}
	for _, tc := range []struct {
		id, conf string
		want     check.Status
	}{
		{"WEB-APA-012", "ProxyRequests On\n", check.Fail},
		{"WEB-APA-012", "ProxyRequests On\n<Proxy \"*\">\n Require all granted\n</Proxy>\n", check.Fail},
		{"WEB-APA-012", "ProxyRequests On\n<Proxy \"*\">\n Require ip 192.0.2.0/24\n</Proxy>\n", check.Pass},
		{"WEB-APA-012", "ProxyRequests On\n<Proxy *>\n Order deny,allow\n Deny from all\n Allow from 192.0.2.7\n</Proxy>\n", check.Pass},
		{"WEB-APA-012", "ProxyRequests Off\nProxyPass / http://127.0.0.1:3000/\n", check.Pass},
		{"WEB-NGX-010", "HttpProtocolOptions Unsafe\n", check.Fail},
		{"WEB-NGX-010", "HttpProtocolOptions LenientMethods Unsafe Allow0.9\n", check.Fail},
		{"WEB-NGX-010", "HttpProtocolOptions Strict\n", check.Pass},
	} {
		if r := runOne(t, tc.id, apa(tc.conf)); r.Status != tc.want {
			t.Errorf("%s %q: want %s, got %s %v", tc.id, tc.conf, tc.want, r.Status, r.Evidence)
		}
	}
	for conf, want := range map[string]check.Status{
		"frontend a\n  option accept-invalid-http-request\n":                check.Fail,
		"defaults\n  option accept-unsafe-violations-in-http-request\n":     check.Fail,
		"frontend a\n  no option accept-invalid-http-request\n":             check.Pass,
		"frontend a\n  # option accept-invalid-http-request\n  mode http\n": check.Pass,
	} {
		f := &sys.Fake{Files: map[string]string{"/etc/haproxy/haproxy.cfg": conf}}
		if r := runOne(t, "WEB-NGX-010", f); r.Status != want {
			t.Errorf("haproxy %q: want %s, got %s", conf, want, r.Status)
		}
	}
	for _, id := range []string{"WEB-NGX-008", "WEB-NGX-009", "WEB-NGX-010", "WEB-NGX-011", "WEB-NGX-012", "WEB-APA-012", "WEB-PHP-006"} {
		if r := runOne(t, id, &sys.Fake{Files: map[string]string{}}); r.Status != check.Skip {
			t.Errorf("%s with nothing installed: want skip, got %s", id, r.Status)
		}
	}
	tr := lab.Hardened()
	tr.IncompleteFiles = map[string]bool{"/etc/nginx/nginx.conf": true}
	for _, id := range []string{"WEB-NGX-008", "WEB-NGX-009", "WEB-NGX-010", "WEB-NGX-011", "WEB-NGX-012", "WEB-APA-012"} {
		if r := runOne(t, id, tr); r.Status != check.Incomplete {
			t.Errorf("%s truncated: want incomplete, got %s", id, r.Status)
		}
	}
}

// ---------- M9: OCSP stapling is informational ----------

func TestOCSPStaplingIsInformational(t *testing.T) {
	for _, id := range []string{"WEB-NGX-005", "WEB-APA-007"} {
		c := check.Get(id)
		if c.Severity != check.Info {
			t.Errorf("%s: severity %s, want info", id, c.Severity)
		}
		if !strings.Contains(c.Rationale, "Let's Encrypt") || !strings.Contains(c.Fix, "ocsp_uri") {
			t.Errorf("%s does not explain when stapling matters", id)
		}
	}
	// Session tickets kept their own Low check.
	f := ngx("http { ssl_stapling on; server { listen 443 ssl; } }")
	if r := runOne(t, "WEB-NGX-005", f); r.Status != check.Pass {
		t.Errorf("stapling on: %s", r.Status)
	}
	if r := runOne(t, "WEB-NGX-013", f); r.Status != check.Fail {
		t.Errorf("tickets default on: %s", r.Status)
	}
}

// ---------- M10: exposure markers and the soft-404 guard ----------

// soft404 answers every path of every site with the same login page.
type soft404 struct {
	*sys.Fake
	page sys.HTTPResponse
}

func (s *soft404) HTTP(context.Context, string, string, string) (sys.HTTPResponse, error) {
	return s.page, nil
}

func (s *soft404) HTTPDo(_ context.Context, r sys.HTTPRequest) (sys.HTTPResponse, error) {
	p := s.page
	if r.HeadersOnly {
		p.Body = ""
	}
	return p, nil
}

func TestSoft404RaisesNoExposureFinding(t *testing.T) {
	body := "<!doctype html><html><head><title>Sign in</title></head><body><form>Password <input type=password></form>" +
		"<script>var cfg = {href: '/x', ref: 'refs/heads', level: 'ERROR', DB_HOST: 1}; // PHP phpMyAdmin Ignition Whoops [core] [error]\nAPP_KEY=x\n# HELP a b\nCREATE TABLE x\n</script></body></html>"
	pages := []sys.HTTPResponse{
		{Status: 200, Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}, Body: body},
		// The same page from a server that sends no usable content type.
		{Status: 200, Header: http.Header{"Content-Type": {"application/octet-stream"}}, Body: body},
		{Status: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: "ref: refs/heads/main\nAPP_KEY=base64:x\n[core]\nadmin:$apr1$a$b\n# TYPE x counter\n12\n"},
	}
	n := 0
	for _, page := range pages {
		s := &soft404{Fake: &sys.Fake{Files: map[string]string{"/etc/apache2/sites-enabled/shop.conf": "<VirtualHost *:443>\n ServerName " + shop + "\n</VirtualHost>\n"}}, page: page}
		for _, c := range check.All() {
			if !strings.HasPrefix(c.ID, "WEB-EXP-") && c.ID != "WEB-CMS-003" && c.ID != "WEB-APP-006" {
				continue
			}
			if c.ID == "WEB-EXP-010" {
				continue // judges the home page itself, not a probed path
			}
			n++
			for _, r := range c.Run(context.Background(), s) {
				if r.Status == check.Fail {
					t.Errorf("%s fired on a soft-404 site (%s): %s %v", c.ID, page.Header.Get("Content-Type"), r.Message, r.Evidence)
				}
			}
		}
		// A soft-404 page is not a security.txt either.
		if r := one(t, "WEB-SEC-001", s); r.Status != check.Fail {
			t.Errorf("WEB-SEC-001 accepted a soft-404 page as security.txt (%s)", page.Header.Get("Content-Type"))
		}
	}
	if n < 3*16 {
		t.Fatalf("only %d exposure rule runs; the guard test lost its subjects", n)
	}
}

func TestExposureMarkersAreAnchored(t *testing.T) {
	plain := func(b string) sys.HTTPResponse {
		return sys.HTTPResponse{Status: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: b}
	}
	site := func(path string, r sys.HTTPResponse) *sys.Fake {
		return webFake("<VirtualHost *:443>\n ServerName "+shop+"\n</VirtualHost>\n", map[string]sys.HTTPResponse{
			"https://" + shop + "/": html("<html>ok</html>"), "https://" + shop + path: r})
	}
	for _, tc := range []struct {
		id, path string
		resp     sys.HTTPResponse
		want     check.Status
	}{
		{"WEB-EXP-001", "/.git/HEAD", plain("ref: refs/heads/main\n"), check.Fail},
		{"WEB-EXP-001", "/.git/HEAD", plain("0123456789abcdef0123456789abcdef01234567\n"), check.Fail},
		{"WEB-EXP-001", "/.git/HEAD", plain("see href: /x and ref: later\n"), check.Pass},
		{"WEB-EXP-001", "/.git/HEAD", html("ref: refs/heads/main\n"), check.Pass},
		{"WEB-EXP-002", "/.env", plain("# comment\nAPP_ENV=prod\nDB_PASSWORD=x\n"), check.Fail},
		{"WEB-EXP-002", "/.env", plain("Please enter your Password= here, DB_ admin\n"), check.Pass},
		{"WEB-EXP-008", "/debug.log", plain("[09-Dec-2026 10:00:00 UTC] PHP Warning:  x in /a.php on line 3\n"), check.Fail},
		{"WEB-EXP-008", "/debug.log", plain("An ERROR happened, PHP is great\n"), check.Pass},
		{"WEB-EXP-012", "/openvapt-probe-404-x7q", sys.HTTPResponse{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: "<html>Our blog post about Ignition and Laravel</html>"}, check.Pass},
		{"WEB-EXP-012", "/openvapt-probe-404-x7q", sys.HTTPResponse{Status: 404, Header: http.Header{"Content-Type": {"text/html"}}, Body: "<html>Ignition <script>window.ignite({})</script> Illuminate\\Routing\\Router</html>"}, check.Fail},
		{"WEB-EXP-012", "/openvapt-probe-404-x7q", sys.HTTPResponse{Status: 404, Header: http.Header{"Content-Type": {"text/html"}}, Body: "<html>Not found. Powered by Ignition Hosting</html>"}, check.Pass},
		{"WEB-EXP-013", "/metrics", plain("# HELP go_goroutines Number of goroutines.\n# TYPE go_goroutines gauge\ngo_goroutines 8\n"), check.Fail},
		{"WEB-EXP-013", "/metrics", plain("Our metrics: # HELP is on the way\n"), check.Pass},
		{"WEB-EXP-015", "/actuator/heapdump", sys.HTTPResponse{Status: 200, Header: http.Header{"Content-Type": {"application/octet-stream"}}, Body: "JAVA PROFILE 1.0.2"}, check.Fail},
		{"WEB-EXP-015", "/actuator/heapdump", html("<html>login</html>"), check.Pass},
		{"WEB-EXP-015", "/actuator/env", sys.HTTPResponse{Status: 200, Header: http.Header{"Content-Type": {"application/vnd.spring-boot.actuator.v3+json"}}, Body: `{"activeProfiles":[],"propertySources":[]}`}, check.Fail},
		{"WEB-EXP-016", "/.DS_Store", sys.HTTPResponse{Status: 200, Header: http.Header{"Content-Type": {"application/octet-stream"}}, Body: "\x00\x00\x00\x01Bud1\x00"}, check.Fail},
		{"WEB-EXP-016", "/.DS_Store", plain("Bud1 is a word\n"), check.Pass},
		{"WEB-EXP-017", "/.htpasswd", plain("alice:$2y$05$abcdefghijklmnopqrstuuJ9n1bqT1dQeW3oK3q1Zb1y8m8Vd3y2\nbob:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n"), check.Fail},
		{"WEB-EXP-017", "/.htpasswd", plain("user: please log in\n"), check.Pass},
		{"WEB-EXP-007", "/.svn/entries", plain("12\n"), check.Fail},
		{"WEB-EXP-007", "/.svn/entries", plain("the dir\nsvn: nothing here\n"), check.Pass},
		{"WEB-EXP-007", "/.hg/requires", plain("dotencode\nfncache\nrevlogv1\nstore\n"), check.Fail},
		{"WEB-EXP-007", "/.hg/requires", plain("visit our store\n"), check.Pass},
	} {
		if r := one(t, tc.id, site(tc.path, tc.resp)); r.Status != tc.want {
			t.Errorf("%s %s %q: want %s, got %s %v", tc.id, tc.path, tc.resp.Body, tc.want, r.Status, r.Evidence)
		}
	}
}

// ---------- M11: CSP evaluator ----------

func TestCSPEvaluatorTable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy []string
		want   string // "" = acceptable, otherwise a fragment of the reason
	}{
		// Google's published strict CSP (csp.withgoogle.com), without and with 'unsafe-eval'.
		{"google strict nonce", []string{"object-src 'none'; script-src 'nonce-r4nd0m' 'unsafe-inline' 'strict-dynamic' https: http:; base-uri 'none'; report-uri https://csp.example.test/"}, ""},
		{"google strict as published", []string{"object-src 'none'; script-src 'nonce-r4nd0m' 'unsafe-inline' 'unsafe-eval' 'strict-dynamic' https: http:; base-uri 'none'; report-uri https://csp.example.test/"}, "unsafe-eval"},
		{"strict nonce minimal", []string{"script-src 'nonce-r4nd0m' 'strict-dynamic'; object-src 'none'; base-uri 'none'"}, ""},
		{"strict hash", []string{"script-src 'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8=' 'strict-dynamic'; object-src 'none'; base-uri 'none'"}, ""},
		{"default none covers object-src", []string{"default-src 'none'; script-src 'self'"}, ""},
		{"default self covers both", []string{"default-src 'self'"}, ""},
		{"no script control", []string{"object-src 'none'; frame-ancestors 'self'"}, "does not restrict scripts"},
		{"broad schemes and shared host", []string{"script-src 'self' https: blob: *.cloudfront.net 'unsafe-hashes'; object-src 'none'"}, "https:"},
		{"shared wildcard host alone", []string{"script-src 'self' *.cloudfront.net; object-src 'none'"}, "hosting service"},
		{"package host without path", []string{"script-src 'self' https://cdn.jsdelivr.net; object-src 'none'"}, "package host"},
		{"package host with folder path", []string{"script-src 'self' https://cdn.jsdelivr.net/npm/lib@1.2.3/; object-src 'none'"}, ""},
		{"package host with a deeper folder path", []string{"script-src 'self' https://cdn.jsdelivr.net/npm/x@1/dist/; object-src 'none'"}, ""},
		{"package host with only a slash", []string{"script-src 'self' https://cdn.jsdelivr.net/; object-src 'none'"}, "package host"},
		{"base-uri set by a second policy", []string{"script-src 'nonce-abc'; object-src 'none'", "base-uri 'none'"}, ""},
		{"nonce with no base-uri in any policy", []string{"script-src 'nonce-abc'; object-src 'none'", "frame-ancestors 'self'"}, "base-uri"},
		{"package host with file path", []string{"script-src 'self' https://cdn.jsdelivr.net/npm/lib@1.2.3/dist/lib.min.js; object-src 'none'"}, ""},
		{"own wildcard is fine", []string{"script-src 'self' *.example.test; object-src 'none'"}, ""},
		{"star", []string{"default-src *; object-src 'none'"}, "allows scripts from almost anywhere"},
		{"data", []string{"script-src data:; object-src 'none'"}, "data:"},
		{"unsafe-inline", []string{"script-src 'self' 'unsafe-inline'; object-src 'none'"}, "inline scripts"},
		{"unsafe-inline neutralised by nonce", []string{"script-src 'self' 'unsafe-inline' 'nonce-abc'; object-src 'none'; base-uri 'self'"}, ""},
		{"unsafe-inline in script-src-elem wins over script-src", []string{"script-src 'self'; script-src-elem 'self' 'unsafe-inline'; object-src 'none'"}, "inline scripts"},
		{"script-src-attr inline handlers", []string{"script-src 'self'; script-src-attr 'unsafe-inline'; object-src 'none'"}, "inline scripts"},
		{"nonce without base-uri", []string{"script-src 'nonce-abc'; object-src 'none'"}, "base-uri"},
		{"no object-src and no default", []string{"script-src 'self'"}, "object-src"},
		{"object-src star", []string{"script-src 'self'; object-src *"}, "plugins"},
		{"first duplicate directive wins", []string{"script-src 'self'; script-src *; object-src 'none'"}, ""},
		{"wasm eval is fine", []string{"script-src 'self' 'wasm-unsafe-eval'; object-src 'none'"}, ""},
		// Several policies are enforced together: the strict one protects.
		{"two headers intersect", []string{"script-src * 'unsafe-inline'", "default-src 'self'; object-src 'none'"}, ""},
		{"two policies in one header", []string{"script-src https:, script-src 'self'; object-src 'none'"}, ""},
		{"both headers weak the same way", []string{"script-src 'unsafe-inline'; object-src 'none'", "script-src 'self' 'unsafe-inline'; object-src 'none'"}, "inline scripts"},
		{"second header does not restrict scripts", []string{"script-src * ; object-src 'none'", "frame-ancestors 'none'"}, "almost anywhere"},
	} {
		got := weakCSPHeaders(tc.policy)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	h := http.Header{}
	h.Set("Content-Security-Policy-Report-Only", "default-src 'self'")
	if got := judgeCSP(h); !strings.Contains(got, "Report-Only") {
		t.Errorf("report-only alone: %q", got)
	}
	h.Add("Content-Security-Policy", "default-src 'self'")
	if got := judgeCSP(h); got != "" {
		t.Errorf("enforced plus report-only: %q", got)
	}
	if got := judgeCSP(http.Header{}); !strings.Contains(got, "missing") {
		t.Errorf("no header: %q", got)
	}
}

// ---------- M12: cookies ----------

func TestCookieRulesTable(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    http.Cookie
		bad  string // "" = no failure
		note bool
	}{
		{"__Host- with Domain and no Secure", http.Cookie{Name: "__Host-sid", Domain: "example.test", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}, "__Host- prefix with a Domain", false},
		{"__Host- without Path", http.Cookie{Name: "__Host-sid", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}, "Path=/", false},
		{"__Host- correct", http.Cookie{Name: "__Host-sid", Secure: true, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode}, "", false},
		{"__Secure- without Secure", http.Cookie{Name: "__Secure-prefs", HttpOnly: true, SameSite: http.SameSiteLaxMode}, "__Secure- prefix without Secure", false},
		{"SameSite=None without Secure", http.Cookie{Name: "widget", HttpOnly: true, SameSite: http.SameSiteNoneMode}, "SameSite=None without Secure", false},
		{"session cookie without HttpOnly", http.Cookie{Name: "PHPSESSID", Secure: true, SameSite: http.SameSiteLaxMode}, "missing HttpOnly", false},
		{"session cookie without SameSite", http.Cookie{Name: "JSESSIONID", Secure: true, HttpOnly: true}, "missing SameSite", false},
		{"preference cookie without HttpOnly is a note", http.Cookie{Name: "theme", Secure: true, SameSite: http.SameSiteLaxMode}, "", true},
		{"consent cookie bare is a note", http.Cookie{Name: "cookie_consent", Secure: true}, "", true},
		{"csrf cookie readable by scripts", http.Cookie{Name: "XSRF-TOKEN", Secure: true, SameSite: http.SameSiteLaxMode}, "", false},
		{"hardened session", http.Cookie{Name: "sid", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}, "", false},
	} {
		c := tc.c
		bad, notes := judgeCookie(&c, true)
		joined := strings.Join(bad, "; ")
		if (tc.bad == "") != (len(bad) == 0) || !strings.Contains(joined, tc.bad) {
			t.Errorf("%s: failures %q, want %q", tc.name, joined, tc.bad)
		}
		if tc.note != (len(notes) > 0) {
			t.Errorf("%s: notes %v, want note=%v", tc.name, notes, tc.note)
		}
	}
	// Through the check: a note alone passes, a prefix violation fails.
	run := func(cs ...*http.Cookie) check.Result {
		home := html("<html>ok</html>")
		home.Cookies = cs
		return one(t, "WEB-CK-001", webFake("<VirtualHost *:443>\n ServerName "+shop+"\n</VirtualHost>\n", map[string]sys.HTTPResponse{"https://" + shop + "/": home}))
	}
	if r := run(&http.Cookie{Name: "theme", Secure: true}); r.Status != check.Pass || len(r.Evidence) != 1 {
		t.Errorf("preference cookie: %s %v", r.Status, r.Evidence)
	}
	if r := run(&http.Cookie{Name: "__Host-sid", Domain: "example.test", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}); r.Status != check.Fail {
		t.Errorf("__Host- with Domain and no Secure must fail, got %s", r.Status)
	}
}

// ---------- M13: Tomcat AJP default address by version ----------

func TestTomcatAJPDefaultAddressByVersion(t *testing.T) {
	const bare = `<Server><Service><Connector port="8009" protocol="AJP/1.3" secretRequired="false" /></Service></Server>`
	tom := func(xml string, more ...string) *sys.Fake {
		f := &sys.Fake{Files: map[string]string{"/opt/tomcat/conf/server.xml": xml}}
		for i := 0; i+1 < len(more); i += 2 {
			f.Files[more[i]] = more[i+1]
		}
		return f
	}
	notes := func(v string) []string {
		return []string{"/opt/tomcat/RELEASE-NOTES", "  Apache Tomcat Version " + v + "\n"}
	}
	for _, tc := range []struct {
		name string
		f    *sys.Fake
		want check.Status
	}{
		{"9.0.30 binds everywhere", tom(bare, notes("9.0.30")...), check.Fail},
		{"9.0.31 binds loopback", tom(bare, notes("9.0.31")...), check.Pass},
		{"8.5.50", tom(bare, notes("8.5.50")...), check.Fail},
		{"8.5.51", tom(bare, notes("8.5.51")...), check.Pass},
		{"8.0.53 never got the change", tom(bare, notes("8.0.53")...), check.Fail},
		{"7.0.100", tom(bare, notes("7.0.100")...), check.Pass},
		{"10.1.30", tom(bare, notes("10.1.30")...), check.Pass},
		{"version unknown", tom(bare), check.Incomplete},
		{"explicit wildcard address on a new release", tom(`<Server><Connector port="8009" protocol="AJP/1.3" address="0.0.0.0" secretRequired="false" /></Server>`, notes("10.1.30")...), check.Fail},
		{"explicit loopback, version unknown", tom(`<Server><Connector port="8009" protocol="AJP/1.3" address="::1" /></Server>`), check.Pass},
		{"secret set, version unknown", tom(`<Server><Connector port="8009" protocol="AJP/1.3" secret="a-long-random-value" /></Server>`), check.Pass},
		{"no AJP connector", tom(`<Server><Connector port="8080" protocol="HTTP/1.1" /></Server>`), check.Pass},
	} {
		if r := one(t, "WEB-TOM-004", tc.f); r.Status != tc.want {
			t.Errorf("%s: want %s, got %s %v", tc.name, tc.want, r.Status, r.Evidence)
		}
	}
	// A distribution package: a new version is a reliable lower bound, an
	// old one may carry the backported change, so it stays undecided.
	deb := func(v string) *sys.Fake {
		return &sys.Fake{Files: map[string]string{"/etc/tomcat9/server.xml": bare, "/etc/os-release": "ID=ubuntu\nVERSION_ID=\"22.04\"\n",
			"/var/lib/dpkg/status": "Package: tomcat9\nStatus: install ok installed\nVersion: " + v + "\n"}}
	}
	if r := one(t, "WEB-TOM-004", deb("9.0.58-1ubuntu0.2")); r.Status != check.Pass {
		t.Errorf("package 9.0.58: want pass, got %s %v", r.Status, r.Evidence)
	}
	if r := one(t, "WEB-TOM-004", deb("9.0.16-3ubuntu0.18.04.2")); r.Status != check.Incomplete {
		t.Errorf("package 9.0.16 with possible backports: want incomplete, got %s %v", r.Status, r.Evidence)
	}
}

// ---------- M17: PHP session.cookie_secure ----------

func TestPHPSessionCookieSecure(t *testing.T) {
	key := "php -r echo ini_get('session.cookie_httponly'),\"\\n\";echo ini_get('session.use_strict_mode'),\"\\n\";echo ini_get('session.cookie_samesite'),\"\\n\";echo ini_get('session.cookie_secure'),\"\\n\";"
	run := func(out string, https bool) check.Result {
		f := &sys.Fake{Files: map[string]string{}, Commands: map[string]string{key: out}}
		if https {
			f.Files["/etc/apache2/sites-enabled/shop.conf"] = "<VirtualHost *:443>\n ServerName " + shop + "\n</VirtualHost>\n"
		}
		return one(t, "WEB-PHP-005", f)
	}
	if r := run("1\n1\nNone\n\n", false); r.Status != check.Fail {
		t.Errorf("SameSite=None without Secure must fail, got %s", r.Status)
	}
	if r := run("1\n1\nLax\n0\n", true); r.Status != check.Fail {
		t.Errorf("Secure off with an HTTPS site must fail, got %s", r.Status)
	}
	if r := run("1\n1\nLax\n\n", false); r.Status != check.Pass || len(r.Evidence) != 1 {
		t.Errorf("Secure off with no HTTPS site is a note, got %s %v", r.Status, r.Evidence)
	}
	if r := run("1\n1\nNone\n1\n", true); r.Status != check.Pass {
		t.Errorf("hardened: got %s %v", r.Status, r.Evidence)
	}
	if !sys.IsAllowed("php", []string{"-r", strings.TrimPrefix(key, "php -r ")}) {
		t.Error("the four-key ini_get command must stay on the read-only allow-list")
	}
}

// ---------- CORS ----------

func TestCORSSkipsWithoutHeadersAndFlagsStaticWildcard(t *testing.T) {
	conf := "<VirtualHost *:443>\n ServerName " + shop + "\n</VirtualHost>\n"
	home := func(kv ...string) *sys.Fake {
		h := html("<html>ok</html>")
		h.Header = h.Header.Clone()
		for i := 0; i+1 < len(kv); i += 2 {
			h.Header.Set(kv[i], kv[i+1])
		}
		return webFake(conf, map[string]sys.HTTPResponse{"https://" + shop + "/": h})
	}
	// No CORS headers even in answer to the probe origin: nothing is granted.
	if r := one(t, "WEB-COR-001", home()); r.Status != check.Pass || len(r.Evidence) == 0 || !strings.Contains(r.Evidence[0], sys.ProbeOrigin) {
		t.Errorf("no CORS headers: want pass naming the probe origin, got %s %q %v", r.Status, r.Message, r.Evidence)
	}
	// The home page is clean without an Origin header but copies the probe
	// origin back: with credentials that fails, without it passes.
	reflect := func(cred bool) *sys.Fake {
		f := home()
		h := html("<html>ok</html>")
		h.Header = h.Header.Clone()
		h.Header.Set("Access-Control-Allow-Origin", sys.ProbeOrigin)
		if cred {
			h.Header.Set("Access-Control-Allow-Credentials", "true")
		}
		f.HTTPResp["https://"+shop+"/#origin"] = h
		return f
	}
	if r := one(t, "WEB-COR-001", reflect(true)); r.Status != check.Fail || !strings.Contains(r.Message, "reflects") {
		t.Errorf("reflected origin with credentials: %s %q", r.Status, r.Message)
	}
	if r := one(t, "WEB-COR-001", reflect(false)); r.Status != check.Pass || !strings.Contains(r.Message, "without credentials") {
		t.Errorf("reflected origin without credentials: %s %q", r.Status, r.Message)
	}
	// Exactly one request carries the Origin header, and only to the home page.
	rf := reflect(true)
	one(t, "WEB-COR-001", rf)
	n := 0
	for _, q := range rf.Requests {
		if q.Origin {
			n++
			if q.Path != "/" || q.HeadersOnly {
				t.Errorf("origin probe sent to %+v", q)
			}
		}
	}
	if n != 1 {
		t.Errorf("want one Origin probe, got %d", n)
	}
	if r := one(t, "WEB-COR-001", home("Access-Control-Allow-Origin", "*", "Access-Control-Allow-Credentials", "true")); r.Status != check.Fail {
		t.Errorf("wildcard with credentials: %s", r.Status)
	}
	if r := one(t, "WEB-COR-001", home("Access-Control-Allow-Origin", "null")); r.Status != check.Fail {
		t.Errorf("null origin: %s", r.Status)
	}
	if r := one(t, "WEB-COR-001", home("Access-Control-Allow-Origin", "https://app.example.test")); r.Status != check.Pass {
		t.Errorf("fixed origin: %s", r.Status)
	}
	f := home()
	f.Files["/etc/nginx/nginx.conf"] = "http { server { location /api/ { add_header Access-Control-Allow-Origin *; add_header Access-Control-Allow-Credentials true; } } }"
	if got := worst(check.Get("WEB-COR-001").Run(context.Background(), f)); got != check.Fail {
		t.Errorf("static wildcard with credentials in nginx: %s", got)
	}
	g := home()
	g.Files["/etc/apache2/apache2.conf"] = "Header always set Access-Control-Allow-Origin \"*\"\nHeader always set Access-Control-Allow-Credentials \"true\"\n"
	if got := worst(check.Get("WEB-COR-001").Run(context.Background(), g)); got != check.Fail {
		t.Errorf("static wildcard with credentials in Apache: %s", got)
	}
	k := home()
	k.Files["/etc/nginx/nginx.conf"] = "http { server { location /a/ { add_header Access-Control-Allow-Origin *; } location /b/ { add_header Access-Control-Allow-Credentials true; } } }"
	if got := worst(check.Get("WEB-COR-001").Run(context.Background(), k)); got != check.Pass {
		t.Errorf("wildcard and credentials in different blocks do not combine: %s", got)
	}
}

// ---------- headers ----------

func TestHSTSPreloadAndDeprecatedHeaders(t *testing.T) {
	for _, tc := range []struct {
		vals []string
		bad  bool
	}{
		{[]string{"max-age=31536000; includeSubDomains; preload"}, false},
		{[]string{"max-age=63072000; includeSubDomains"}, false},
		{[]string{"max-age=300"}, false}, // short max-age without preload is WEB-HDR-001's finding
		{[]string{"max-age=300; includeSubDomains; preload"}, true},
		{[]string{"max-age=31536000; preload"}, true},
		{[]string{"max-age=31536000; includeSubDomains", "max-age=0"}, true},
		{nil, false},
	} {
		if got := len(hstsPreloadProblems(tc.vals)) > 0; got != tc.bad {
			t.Errorf("%v: bad=%v, want %v", tc.vals, got, tc.bad)
		}
	}
	h := http.Header{}
	h.Set("X-XSS-Protection", "0")
	if len(deprecatedHeaders(h)) != 0 {
		t.Error("X-XSS-Protection: 0 is the recommended value")
	}
	h.Set("X-XSS-Protection", "1; mode=block")
	h.Set("Feature-Policy", "camera 'none'")
	h.Set("Public-Key-Pins", "pin-sha256=\"x\"; max-age=5")
	if got := deprecatedHeaders(h); len(got) != 3 {
		t.Errorf("want three deprecated headers, got %v", got)
	}
}

// ---------- PHP-FPM ----------

func TestPHPFPMPoolTable(t *testing.T) {
	const ngxFcgi = "http { server { location ~ \\.php$ { fastcgi_pass 127.0.0.1:9000; } } }"
	for _, tc := range []struct {
		name, pool, ini string
		want            check.Status
	}{
		{"unix socket", "[www]\nlisten = /run/php/php-fpm.sock\n", "cgi.fix_pathinfo=0\n", check.Pass},
		{"loopback tcp", "[www]\nlisten = 127.0.0.1:9000\n", "cgi.fix_pathinfo=0\n", check.Pass},
		{"ipv6 loopback", "[www]\nlisten = [::1]:9000\n", "cgi.fix_pathinfo=0\n", check.Pass},
		{"bare port", "[www]\nlisten = 9000\n", "cgi.fix_pathinfo=0\n", check.Fail},
		{"wildcard", "[www]\nlisten = 0.0.0.0:9000\n", "cgi.fix_pathinfo=0\n", check.Fail},
		{"ipv6 wildcard", "[www]\nlisten = [::]:9000\n", "cgi.fix_pathinfo=0\n", check.Fail},
		{"wildcard with client list", "[www]\nlisten = 0.0.0.0:9000\nlisten.allowed_clients = 192.0.2.10\n", "cgi.fix_pathinfo=0\n", check.Pass},
		{"commented client list", "[www]\nlisten = 10.0.0.5:9000\n;listen.allowed_clients = 127.0.0.1\n", "cgi.fix_pathinfo=0\n", check.Fail},
		{"empty extension limit", "[www]\nlisten = /run/php.sock\nsecurity.limit_extensions =\n", "cgi.fix_pathinfo=0\n", check.Fail},
		{"fix_pathinfo default with default limit is a note", "[www]\nlisten = /run/php.sock\n", "; nothing set\n", check.Pass},
		{"fix_pathinfo on with widened limit", "[www]\nlisten = /run/php.sock\nsecurity.limit_extensions = .php .html\n", "cgi.fix_pathinfo = 1\n", check.Fail},
		{"pool override turns fix_pathinfo off", "[www]\nlisten = /run/php.sock\nsecurity.limit_extensions = .php .html\nphp_admin_value[cgi.fix_pathinfo] = 0\n", "cgi.fix_pathinfo = 1\n", check.Pass},
		{"global section only", "[global]\npid = /run/php-fpm.pid\n", "", check.Skip},
	} {
		f := &sys.Fake{Files: map[string]string{"/etc/php/8.3/fpm/pool.d/www.conf": tc.pool, "/etc/php/8.3/fpm/php.ini": tc.ini, "/etc/nginx/nginx.conf": ngxFcgi}}
		if r := one(t, "WEB-PHP-006", f); r.Status != tc.want {
			t.Errorf("%s: want %s, got %s %v", tc.name, tc.want, r.Status, r.Evidence)
		}
	}
}

// ---------- M16: sites on a port other than 80 or 443 ----------

func TestSiteOnOtherPortIsFetchedAndNamedWithItsPort(t *testing.T) {
	conf := "server {\n listen 8443 ssl;\n server_name " + shop + ";\n}\n"
	f := &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/shop.conf": conf}, HTTPResp: map[string]sys.HTTPResponse{
		// A different default site answers on 443 and must not be judged.
		"https://" + shop + "/":               html("<html>default site</html>"),
		"https://" + shop + ":8443/":          html("<html>shop</html>"),
		"https://" + shop + ":8443/.git/HEAD": {Status: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: "ref: refs/heads/main\n"},
	}}
	r := one(t, "WEB-EXP-001", f)
	if r.Status != check.Fail || r.Target != shop+":8443" {
		t.Fatalf("want a finding on %s:8443, got %+v", shop, r)
	}
	for _, q := range f.Requests {
		if q.Port != "8443" || q.Scheme != "https" {
			t.Errorf("request left the configured port: %+v", q)
		}
	}
	// Plain HTTP on 8080 only: nothing on port 80 must not read as "not served".
	g := &sys.Fake{Files: map[string]string{"/etc/apache2/sites-enabled/a.conf": "Listen 8080\n<VirtualHost *:8080>\n ServerName " + shop + "\n</VirtualHost>\n"},
		HTTPResp: map[string]sys.HTTPResponse{"http://" + shop + ":8080/": html("<html>shop</html>")}}
	if r := one(t, "WEB-TLS-001", g); r.Status != check.Fail || r.Target != shop+":8080" {
		t.Errorf("plain HTTP on 8080: %+v", r)
	}
	// A configured port that does not answer is Incomplete and names the port.
	h := &sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/shop.conf": conf}}
	if r := one(t, "WEB-EXP-001", h); r.Status != check.Incomplete || !strings.Contains(r.Message, "port 8443") {
		t.Errorf("dead port: %+v", r)
	}
}

// The heap dump probe is a HEAD request: no body is ever asked for.
func TestHeapDumpProbeIsHeadersOnly(t *testing.T) {
	conf := "<VirtualHost *:443>\n ServerName " + shop + "\n</VirtualHost>\n"
	f := webFake(conf, map[string]sys.HTTPResponse{
		"https://" + shop + "/":                  html("<html>ok</html>"),
		"https://" + shop + "/actuator/heapdump": {Status: 200, Header: http.Header{"Content-Type": {"application/octet-stream"}}, Body: "JAVA PROFILE 1.0.2"},
	})
	if r := one(t, "WEB-EXP-015", f); r.Status != check.Fail {
		t.Fatalf("heap dump not found by headers: %+v", r)
	}
	seen := false
	for _, q := range f.Requests {
		if q.Path == "/actuator/heapdump" {
			seen = true
			if !q.HeadersOnly {
				t.Errorf("heap dump requested with a body: %+v", q)
			}
		} else if q.HeadersOnly {
			t.Errorf("unexpected HEAD request: %+v", q)
		}
	}
	if !seen {
		t.Fatal("heap dump path was not requested")
	}
}

// ---------- OCSP stapling is judged against the served certificate ----------

func TestOCSPStaplingFollowsServedCertificate(t *testing.T) {
	later := time.Now().Add(60 * 24 * time.Hour)
	for _, tc := range []struct {
		id   string
		make func(conf string) *sys.Fake
		off  string
		on   string
	}{
		{"WEB-NGX-005", func(conf string) *sys.Fake {
			return &sys.Fake{Files: map[string]string{"/etc/nginx/nginx.conf": "http {\n" + conf + "\nserver {\n listen 443 ssl;\n server_name " + shop + ";\n ssl_certificate /etc/ssl/a.pem;\n}\n}\n"}}
		}, "", "ssl_stapling on;"},
		{"WEB-APA-007", func(conf string) *sys.Fake {
			return &sys.Fake{Files: map[string]string{"/etc/apache2/apache2.conf": "SSLEngine on\n" + conf + "\n", "/etc/apache2/sites-enabled/shop.conf": "<VirtualHost *:443>\n ServerName " + shop + "\n</VirtualHost>\n"}}
		}, "", "SSLUseStapling On"},
	} {
		// The served certificate names no responder: nothing to staple.
		f := tc.make(tc.off)
		f.TLSResp = map[string]sys.TLSInfo{"443/" + shop + "/1.3": {Version: tls.VersionTLS13, NotAfter: later}}
		if r := runOne(t, tc.id, f); r.Status != check.Skip || !strings.Contains(r.Message, "no OCSP responder") {
			t.Errorf("%s without a responder: %s %q", tc.id, r.Status, r.Message)
		}
		// It names one and stapling is off: reported, with the responder host only.
		f = tc.make(tc.off)
		f.TLSResp = map[string]sys.TLSInfo{"443/" + shop + "/1.3": {Version: tls.VersionTLS13, NotAfter: later, OCSPServers: []string{"http://ocsp.ca.example.test/path"}}}
		r := runOne(t, tc.id, f)
		if r.Status != check.Fail || !strings.Contains(strings.Join(r.Evidence, "\n"), "responder ocsp.ca.example.test)") {
			t.Errorf("%s with a responder and stapling off: %s %v", tc.id, r.Status, r.Evidence)
		}
		// Stapling on passes whatever the certificate says.
		f = tc.make(tc.on)
		f.TLSResp = map[string]sys.TLSInfo{"443/" + shop + "/1.3": {Version: tls.VersionTLS13, NotAfter: later}}
		if r := runOne(t, tc.id, f); r.Status != check.Pass {
			t.Errorf("%s with stapling on: %s", tc.id, r.Status)
		}
		// No certificate could be read: judged from the configuration, and said so.
		r = runOne(t, tc.id, tc.make(tc.off))
		if r.Status != check.Fail || !strings.Contains(strings.Join(r.Evidence, "\n"), "configuration alone") {
			t.Errorf("%s with no readable certificate: %s %v", tc.id, r.Status, r.Evidence)
		}
	}
}

// A truncated unit file may hold the very flag an application check looks
// for: the result is Incomplete, never Pass or Skip.
func TestApplicationUnitChecksIncompleteOnPartialUnits(t *testing.T) {
	const unit = "/etc/systemd/system/api.service"
	mk := func(exec string) *sys.Fake {
		return &sys.Fake{Files: map[string]string{unit: "[Service]\nExecStart=" + exec + "\n"}, IncompleteFiles: map[string]bool{}}
	}
	ids := []string{}
	for _, c := range check.All() {
		f := mk("/usr/bin/node /srv/api/server.js")
		rs := c.Run(context.Background(), f)
		if c.Domain == check.DomainWeb && len(rs) == 1 && rs[0].Target == "systemd units" && rs[0].Status == check.Pass {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) < 2 {
		t.Fatalf("expected several unit-based application checks to pass on a clean unit, got %v", ids)
	}
	for _, id := range ids {
		f := mk("/usr/bin/node /srv/api/server.js")
		f.IncompleteFiles[unit] = true
		if r := runOne(t, id, f); r.Status != check.Incomplete || !strings.Contains(strings.Join(r.Evidence, " "), "api.service") {
			t.Errorf("%s with a truncated unit: want Incomplete naming it, got %s %v", id, r.Status, r.Evidence)
		}
	}
	// A finding in the readable part still fails.
	f := mk("/usr/bin/node --inspect=0.0.0.0:9229 /srv/api/server.js")
	f.IncompleteFiles[unit] = true
	failed := false
	for _, id := range ids {
		if runOne(t, id, f).Status == check.Fail {
			failed = true
		}
	}
	if !failed {
		t.Error("an exposed inspector in a truncated unit must still fail")
	}
}

// A site file that is closed leaves open whether a site uses HTTPS.
func TestSessionCookieWithAClosedSiteFile(t *testing.T) {
	const site = "/etc/apache2/sites-enabled/shop.conf"
	key := "php -r echo ini_get('session.cookie_httponly'),\"\\n\";echo ini_get('session.use_strict_mode'),\"\\n\";echo ini_get('session.cookie_samesite'),\"\\n\";echo ini_get('session.cookie_secure'),\"\\n\";"
	for denied, want := range map[bool]check.Status{false: check.Fail, true: check.Incomplete} {
		f := &sys.Fake{
			Commands: map[string]string{key: "1\n1\nLax\n0\n"},
			Files:    map[string]string{site: "<VirtualHost *:443>\nServerName shop.example\nSSLEngine on\n</VirtualHost>\n"},
			Denied:   map[string]bool{site: denied},
		}
		if r := check.Get("WEB-PHP-005").Run(t.Context(), f); r[0].Status != want {
			t.Errorf("closed %v: %s %s, want %s", denied, r[0].Status, r[0].Message, want)
		}
	}
}
