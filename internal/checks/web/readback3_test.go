package web

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// siteResult returns the result whose target names the shop site, with or
// without a port.
func siteResult(t *testing.T, id string, f sys.System) check.Result {
	t.Helper()
	for _, r := range check.Get(id).Run(context.Background(), f) {
		if strings.HasPrefix(r.Target, shop) {
			return r
		}
	}
	t.Fatalf("%s: no result for %s", id, shop)
	return check.Result{}
}

// The third read-back round. Each case answered "local-only" before and
// must fail.
func TestLocalOnlyThirdReadBack(t *testing.T) {
	shopLocal := "<VirtualHost *:443>\n ServerName " + shop + "\n" + apaMetricsLocal + "\n</VirtualHost>\n"
	// The address is a name, which this scan does not resolve: the site is
	// still requested, so the main server cases below stay strict.
	public := "<VirtualHost web.example.test:443>\n ServerName " + shop + "\n" + apaMetricsLocal + "\n</VirtualHost>\n"
	for _, tc := range []struct{ name, main, sites string }{
		// 1: the Apache main server answers for the Listen address no virtual host claims.
		{"main server proxies the path", apaMain + "Listen 443\n", public + "ProxyPass /metrics http://127.0.0.1:9100/metrics\n"},
		{"main server on a second Listen address", apaMain + "Listen web.example.test:443\nListen 203.0.113.6:443\n", public},
		// 2: relative includes resolve under a ServerRoot that is not read.
		{"ServerRoot outside the folders read", "ServerRoot \"/opt/apache\"\nInclude conf/extra/*.conf\n" + apaMain, shopLocal},
		// 3: an include path with a variable.
		{"include with a variable", apaMain + "Include ${APACHE_CONFDIR}/extra.conf\n", shopLocal},
		// 5: a continued line.
		{"continued ErrorDocument 403", apaMain, "ErrorDocument \\\n 403 /app/denied\n" + shopLocal},
		{"continued include outside the folders", apaMain, shopLocal + "Include \\\n /opt/app/apache.conf\n"},
	} {
		f := apaFiles(tc.sites)
		f.Files["/etc/apache2/apache2.conf"] = tc.main
		if r := shopResult(t, "WEB-EXP-013", f); r.Status != check.Fail {
			t.Errorf("Apache, %s: want fail, got %+v", tc.name, r)
		}
	}
	// The main server passes when it carries the restriction itself.
	f := apaFiles(public + apaMetricsLocal + "\n")
	f.Files["/etc/apache2/apache2.conf"] = apaMain + "Listen 443\n"
	if r := shopResult(t, "WEB-EXP-013", f); r.Status != check.Pass {
		t.Errorf("Apache, main server restricted as well: want pass, got %+v", r)
	}

	// Bound to a literal address, the site is never judged from what the main
	// server answers on loopback: not a pass, whatever that answer is.
	f = apaFiles(strings.Replace(public, "web.example.test", "203.0.113.5", 1))
	f.Files["/etc/apache2/apache2.conf"] = apaMain + "Listen 443\n"
	if r := shopResult(t, "WEB-EXP-013", f); r.Status != check.Incomplete || !strings.Contains(r.Message, "127.0.0.1") {
		t.Errorf("Apache, site on a literal address: want incomplete, got %+v", r)
	}

	// 1: nginx holds the port on loopback, Apache on a public address.
	f = &sys.Fake{
		Files: map[string]string{
			"/etc/nginx/nginx.conf":     "http {\nserver {\n listen 127.0.0.1:443 ssl;\n server_name " + shop + ";\n " + ngxMetricsLocal + "\n}\n}\n",
			"/etc/apache2/apache2.conf": "Listen 203.0.113.5:443\n",
		},
		HTTPResp: map[string]sys.HTTPResponse{"https://" + shop + "/": html("<html>ok</html>"), "https://" + shop + "/metrics": metricsBody},
	}
	if r := shopResult(t, "WEB-EXP-013", f); r.Status != check.Fail {
		t.Errorf("nginx on loopback, Apache Listen on a public address: want fail, got %+v", r)
	}

	// 4: Lua code in the selected location or a level above it.
	for name, servers := range map[string]string{
		"access_by_lua_file in the location": ngxShop("location /metrics { access_by_lua_file /etc/nginx/lua/open.lua; allow 127.0.0.1; deny all; }"),
		"rewrite_by_lua_file in the server":  ngxShop("rewrite_by_lua_file /etc/nginx/lua/route.lua;\n" + ngxMetricsLocal),
		"access_by_lua_block in http":        "access_by_lua_block { return }\n" + ngxShop(ngxMetricsLocal),
		"content_by_lua in the location":     ngxShop("location /metrics { allow 127.0.0.1; deny all; content_by_lua 'ngx.say(1)'; }"),
	} {
		if r := ngxProbe(t, "WEB-EXP-013", servers, "/metrics", metricsBody); r.Status != check.Fail {
			t.Errorf("nginx, %s: want fail, got %+v", name, r)
		}
	}
}

// The "best" Fix of the checks, a listener bound to loopback, passes when
// that listener is the one probed, unless something else takes the port on
// a wider address.
func TestLocalOnlyLoopbackListener(t *testing.T) {
	const ngxStatus = "server {\n listen 127.0.0.1:8080;\n server_name " + shop + ";\n location = /nginx_status { stub_status; }\n}\n"
	const apaStatus = "<VirtualHost 127.0.0.1:8080>\n ServerName " + shop + "\n <Location /server-status>\n  SetHandler server-status\n </Location>\n</VirtualHost>\n"
	ngxResp := map[string]sys.HTTPResponse{"http://" + shop + ":8080/": html("<html>ok</html>"), "http://" + shop + ":8080/nginx_status": plain("Active connections: 1")}
	apaResp := map[string]sys.HTTPResponse{"http://" + shop + ":8080/": html("<html>ok</html>"),
		"http://" + shop + ":8080/server-status": html("<html><title>Apache Status</title><h1>Apache Server Status for shop</h1></html>")}
	for _, tc := range []struct {
		name  string
		files map[string]string
		resp  map[string]sys.HTTPResponse
		want  check.Status
	}{
		{"nginx loopback listener", map[string]string{"/etc/nginx/nginx.conf": "http {\n" + ngxStatus + "}\n"}, ngxResp, check.Pass},
		{"nginx loopback listener, IPv6 as well", map[string]string{"/etc/nginx/nginx.conf": "http {\n" + strings.Replace(ngxStatus, "listen 127.0.0.1:8080;", "listen 127.0.0.1:8080;\n listen [::1]:8080;", 1) + "}\n"}, ngxResp, check.Pass},
		{"nginx loopback listener with realip in http", map[string]string{"/etc/nginx/nginx.conf": "http {\nset_real_ip_from 10.0.0.0/8;\n" + ngxStatus + "}\n"}, ngxResp, check.Pass},
		{"nginx block also on the wildcard", map[string]string{"/etc/nginx/nginx.conf": "http {\n" + strings.Replace(ngxStatus, "listen 127.0.0.1:8080;", "listen 127.0.0.1:8080;\n listen 8080;", 1) + "}\n"}, ngxResp, check.Fail},
		{"nginx listen on a name", map[string]string{"/etc/nginx/nginx.conf": "http {\n" + strings.Replace(ngxStatus, "127.0.0.1:8080", "localhost:8080", 1) + "}\n"}, ngxResp, check.Fail},
		{"nginx second block on a public address", map[string]string{"/etc/nginx/nginx.conf": "http {\n" + ngxStatus + "server {\n listen 203.0.113.5:8080;\n server_name other.example.test;\n location = /nginx_status { stub_status; }\n}\n}\n"}, ngxResp, check.Fail},
		{"nginx loopback listener, Apache Listen on the port", map[string]string{"/etc/nginx/nginx.conf": "http {\n" + ngxStatus + "}\n", "/etc/apache2/apache2.conf": "Listen 8080\n"}, ngxResp, check.Fail},
		{"Apache loopback virtual host", map[string]string{"/etc/apache2/apache2.conf": apaMain + "Listen 127.0.0.1:8080\n", "/etc/apache2/sites-enabled/status.conf": apaStatus}, apaResp, check.Pass},
		{"Apache loopback virtual host, Listen on every address", map[string]string{"/etc/apache2/apache2.conf": apaMain + "Listen 8080\n", "/etc/apache2/sites-enabled/status.conf": apaStatus}, apaResp, check.Fail},
		{"Apache loopback virtual host beside a public one", map[string]string{"/etc/apache2/apache2.conf": apaMain + "Listen 127.0.0.1:8080\n",
			"/etc/apache2/sites-enabled/status.conf": apaStatus + "<VirtualHost 203.0.113.5:8080>\n ServerName other.example.test\n</VirtualHost>\n"}, apaResp, check.Fail},
	} {
		r := siteResult(t, "WEB-EXP-006", &sys.Fake{Files: tc.files, HTTPResp: tc.resp})
		if r.Status != tc.want {
			t.Errorf("%s: want %v, got %+v", tc.name, tc.want, r)
		}
		if tc.want == check.Pass && !strings.Contains(strings.Join(r.Evidence, " "), "loopback address only") {
			t.Errorf("%s: want the loopback binding as evidence, got %v", tc.name, r.Evidence)
		}
	}
}

func TestApacheContinuedLinesAreJoined(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{"/etc/apache2/apache2.conf": "SSLProtocol all \\\n -SSLv3 \\\n -TLSv1\nHeader set X \"a\\\\\"\nServerTokens Prod\n"}}
	c := readServerConf(context.Background(), f, apacheKind)
	if l := c.directive("sslprotocol"); len(l) != 1 || strings.Join(strings.Fields(l[0].Value), " ") != "all -SSLv3 -TLSv1" {
		t.Errorf("continued SSLProtocol line: got %+v", l)
	}
	if !c.anyValue("servertokens") || len(c.Lines) != 3 {
		t.Errorf("want three directives, a doubled backslash does not continue the line: %+v", c.Lines)
	}
}

// readLog records every path a configuration read opens.
type readLog struct {
	*sys.Fake
	read map[string]bool
}

func (l readLog) ReadFile(ctx context.Context, p string) (sys.ReadResult, error) {
	l.read[p] = true
	return l.Fake.ReadFile(ctx, p)
}

func (l readLog) ReadFileNoFollow(ctx context.Context, p string) (sys.ReadResult, error) {
	l.read[p] = true
	return l.Fake.ReadFileNoFollow(ctx, p)
}

// A certbot-style site keeps its TLS settings in
// /etc/letsencrypt/options-ssl-nginx.conf. That one file is followed and
// judged; no other include under /etc/letsencrypt is followed.
func TestPackagedIncludesOutsideTheServerFolders(t *testing.T) {
	site := func(include string) string {
		return "server {\n listen 443 ssl;\n server_name " + shop + ";\n ssl_certificate /etc/letsencrypt/live/shop/fullchain.pem;\n ssl_certificate_key /etc/letsencrypt/live/shop/privkey.pem;\n include " + include + ";\n " + ngxMetricsLocal + "\n}\n"
	}
	ngx := func(include, options string) *sys.Fake {
		return &sys.Fake{Files: map[string]string{
			"/etc/nginx/nginx.conf":                   "http {\n server_tokens off;\n" + site(include) + "}\n",
			"/etc/letsencrypt/options-ssl-nginx.conf": options,
		}, HTTPResp: map[string]sys.HTTPResponse{"https://" + shop + "/": html("<html>ok</html>"), "https://" + shop + "/metrics": metricsBody}, Infos: map[string]sys.FileInfo{}}
	}
	const options = "/etc/letsencrypt/options-ssl-nginx.conf"
	good := ngx(options, "ssl_session_cache shared:le_nginx_SSL:10m;\nssl_session_tickets off;\nssl_protocols TLSv1.2 TLSv1.3;\n")
	weak := ngx(options, "ssl_session_tickets on;\nssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n")
	for _, id := range []string{"WEB-NGX-013", "WEB-NGX-003"} {
		if r := one(t, id, good); r.Status != check.Pass {
			t.Errorf("%s, hardened certbot options file: want pass, got %+v", id, r)
		}
		r := one(t, id, weak)
		if r.Status != check.Fail || !strings.Contains(strings.Join(r.Evidence, " "), options) {
			t.Errorf("%s, weak certbot options file: want fail with the file as evidence, got %+v", id, r)
		}
	}
	if c := readServerConf(context.Background(), good, nginxKind); c.Outside || !c.Complete {
		t.Errorf("certbot options include: want not Outside and Complete, got %v %v", c.Outside, c.Complete)
	}
	if r := shopResult(t, "WEB-EXP-013", good); r.Status != check.Pass {
		t.Errorf("local-only with the certbot options include: want pass, got %+v", r)
	}
	// The RHEL nginx package loads its module files this way.
	mod := &sys.Fake{Files: map[string]string{
		"/etc/nginx/nginx.conf":                         "include /usr/share/nginx/modules/*.conf;\nhttp {\n server_tokens off;\n}\n",
		"/usr/share/nginx/modules/mod-stream.conf":      "load_module \"/usr/lib64/nginx/modules/ngx_stream_module.so\";\n",
		"/usr/share/nginx/modules/extra/mod-other.conf": "load_module x;\n",
	}}
	if c := readServerConf(context.Background(), mod, nginxKind); c.Outside || !c.Complete || !c.anyValue("load_module") || len(c.Paths) != 2 {
		t.Errorf("RHEL module include: want the one module file read and not Outside, got Outside=%v Complete=%v paths=%v", c.Outside, c.Complete, c.Paths)
	}
	// A linked options file is not read and leaves the result undecided.
	linked := ngx(options, "ssl_session_tickets off;\n")
	linked.Infos[options] = sys.FileInfo{Path: options, Mode: fs.ModeSymlink | 0o777}
	if c := readServerConf(context.Background(), linked, nginxKind); c.Complete || c.anyValue("ssl_session_tickets") {
		t.Errorf("linked options file: want it unread and the configuration not complete, got %+v", c.Paths)
	}

	// Anything else under /etc/letsencrypt, or reached with "..", is never
	// opened and counts as an include that was not followed.
	secrets := map[string]string{
		"/etc/letsencrypt/live/x/privkey.pem":          "KEY",
		"/etc/letsencrypt/renewal/x.conf":              "account = 1\n",
		"/etc/letsencrypt/accounts/a/private_key.json": "{}",
		"/etc/letsencrypt/options-ssl-other.conf":      "ssl_session_tickets off;\n",
		"/etc/letsencrypt/cli.ini":                     "email = x\n",
		"/usr/share/nginx/html/index.conf":             "x;\n",
	}
	for _, include := range []string{
		"/etc/letsencrypt/live/x/privkey.pem", "/etc/letsencrypt/renewal/x.conf", "/etc/letsencrypt/renewal/*.conf",
		"/etc/letsencrypt/*", "/etc/letsencrypt/*.conf", "/etc/letsencrypt/options-ssl-*.conf", "/etc/letsencrypt/cli.ini",
		"/etc/letsencrypt/accounts/a/private_key.json", "/etc/letsencrypt/options-ssl-nginx.conf/../live/x/privkey.pem",
		"/usr/share/nginx/modules/../html/index.conf", "/usr/share/nginx/modules/*/../../html/*.conf", "/etc/letsencrypt/options-ssl-apache.conf",
	} {
		f := ngx(include, "ssl_session_tickets off;\n")
		for p, v := range secrets {
			f.Files[p] = v
		}
		f.Files["/etc/letsencrypt/options-ssl-apache.conf"] = "SSLProtocol all\n"
		l := readLog{f, map[string]bool{}}
		c := readServerConf(context.Background(), l, nginxKind)
		if !c.Outside {
			t.Errorf("include %s: want Outside", include)
		}
		for p := range l.read {
			if p != "/etc/nginx/nginx.conf" && p != "/usr/local/nginx/conf/nginx.conf" {
				t.Errorf("include %s: %s was opened", include, p)
			}
		}
		if r := shopResult(t, "WEB-EXP-013", f); r.Status != check.Fail {
			t.Errorf("include %s: local-only must stay undecided, got %+v", include, r)
		}
	}

	// Apache: the certbot options file is read, a renewal file is not.
	apa := &sys.Fake{Files: map[string]string{
		"/etc/apache2/apache2.conf":                "Include /etc/letsencrypt/options-ssl-apache.conf\nInclude /etc/letsencrypt/renewal/x.conf\nInclude /etc/letsencrypt/options-ssl-nginx.conf\n",
		"/etc/letsencrypt/options-ssl-apache.conf": "SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1\nSSLSessionTickets off\n",
		"/etc/letsencrypt/options-ssl-nginx.conf":  "ssl_session_tickets off;\n",
		"/etc/letsencrypt/renewal/x.conf":          "account = 1\n",
	}}
	l := readLog{apa, map[string]bool{}}
	c := readServerConf(context.Background(), l, apacheKind)
	if !c.anyValue("sslsessiontickets") || !c.Outside || l.read["/etc/letsencrypt/renewal/x.conf"] || l.read["/etc/letsencrypt/options-ssl-nginx.conf"] {
		t.Errorf("Apache: want the options file read, the others not, and Outside; read %v, Outside=%v", l.read, c.Outside)
	}
}
