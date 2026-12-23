package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Main configuration files of the test servers. The local-only test reads
// only what the server's own main file includes.
const (
	ngxMain = "http {\n include /etc/nginx/sites-enabled/*;\n}\n"
	apaMain = "IncludeOptional mods-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n"
)

var (
	metricsBody = plain("# HELP http_requests_total Requests.\n# TYPE http_requests_total counter\n")
	envBody     = sys.HTTPResponse{Status: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: `{"propertySources":[]}`}
)

// ngxProbe runs check id against an nginx whose http block holds servers,
// with path answering on the shop site.
func ngxProbe(t *testing.T, id, servers, path string, resp sys.HTTPResponse) check.Result {
	t.Helper()
	return shopResult(t, id, &sys.Fake{
		Files:    map[string]string{"/etc/nginx/nginx.conf": "http {\n" + servers + "\n}\n"},
		HTTPResp: map[string]sys.HTTPResponse{"https://" + shop + "/": html("<html>ok</html>"), "https://" + shop + path: resp},
	})
}

// shopResult returns the result for the shop site; a second site named in
// the configuration does not answer and is reported apart.
func shopResult(t *testing.T, id string, f sys.System) check.Result {
	t.Helper()
	for _, r := range check.Get(id).Run(context.Background(), f) {
		if r.Target == shop {
			return r
		}
	}
	t.Fatalf("%s: no result for %s", id, shop)
	return check.Result{}
}

// ngxShop is the probed site's server block around body.
func ngxShop(body string) string {
	return "server {\n listen 443 ssl;\n server_name " + shop + ";\n" + body + "\n}\n"
}

// apaProbe runs WEB-EXP-013 against an Apache whose shop virtual host holds
// vhost, with extra configuration after it.
func apaProbe(t *testing.T, vhost, after string) check.Result {
	t.Helper()
	f := webFake("<VirtualHost *:443>\n ServerName "+shop+"\n"+vhost+"\n</VirtualHost>\n"+after, map[string]sys.HTTPResponse{
		"https://" + shop + "/": html("<html>ok</html>"), "https://" + shop + "/metrics": metricsBody})
	f.Files["/etc/apache2/apache2.conf"] = apaMain
	return shopResult(t, "WEB-EXP-013", f)
}

// The ten cases of the 2026-12-09 read-back review: each one answered
// "local-only" before and must fail.
func TestLocalOnlyAdversarial(t *testing.T) {
	const m = "WEB-EXP-013"
	ngxCases := []struct{ name, id, servers, path string }{
		{"wider allow before loopback", m, ngxShop("location /metrics { allow 203.0.113.0/24; allow 127.0.0.1; deny all; }"), "/metrics"},
		{"allow all first", m, ngxShop("location /metrics { allow all; allow 127.0.0.1; deny all; }"), "/metrics"},
		{"loopback address with prefix length 0", m, ngxShop("location /metrics { allow 127.0.0.1/0; deny all; }"), "/metrics"},
		{"satisfy any in the location", m, ngxShop("location /metrics { satisfy any; allow 127.0.0.1; deny all; auth_basic x; }"), "/metrics"},
		{"satisfy any in the server", m, ngxShop("satisfy any;\nlocation /metrics { allow 127.0.0.1; deny all; }"), "/metrics"},
		{"restriction only in a comment", m, ngxShop("# location /metrics { allow 127.0.0.1; deny all; }\nlocation /metrics { proxy_pass http://127.0.0.1:9100; }"), "/metrics"},
		{"longer path restricted, probed path open", m, ngxShop("location /metrics/internal { allow 127.0.0.1; deny all; }\nlocation /metrics { proxy_pass http://127.0.0.1:9100; }"), "/metrics"},
		{"exact health location restricted, actuator proxied", "WEB-EXP-015", ngxShop("location = /actuator/health { allow 127.0.0.1; deny all; }\nlocation /actuator { proxy_pass http://127.0.0.1:8080; }"), "/actuator/env"},
		{"restriction in another server block", m, "server {\n listen 443 ssl;\n server_name other.example.test;\n location /metrics { allow 127.0.0.1; deny all; }\n}\n" + ngxShop("location /metrics { proxy_pass http://127.0.0.1:9100; }"), "/metrics"},
		{"restriction on another port of the same name", m, "server {\n listen 8443 ssl;\n server_name " + shop + ";\n location /metrics { allow 127.0.0.1; deny all; }\n}\n" + ngxShop(""), "/metrics"},
		// Further forms that leave the outcome undecided.
		{"regular expression location takes the path", m, ngxShop("location /metrics { allow 127.0.0.1; deny all; }\nlocation ~ ^/met { proxy_pass http://127.0.0.1:9100; }"), "/metrics"},
		{"return answers before the access rules", m, ngxShop("location /metrics { allow 127.0.0.1; deny all; return 200 ok; }"), "/metrics"},
		{"nested block in the location", m, ngxShop("location /metrics { allow 127.0.0.1; deny all; limit_except GET { allow all; } }"), "/metrics"},
		{"deny all before the allow", m, ngxShop("location /metrics { deny all; allow 127.0.0.1; }"), "/metrics"},
		{"deny all alone", m, ngxShop("location /metrics { deny all; }"), "/metrics"},
		{"server-level rewrite", m, ngxShop("rewrite ^/metrics$ /open last;\nlocation /metrics { allow 127.0.0.1; deny all; }"), "/metrics"},
	}
	for _, tc := range ngxCases {
		resp := metricsBody
		if tc.id != m {
			resp = envBody
		}
		if r := ngxProbe(t, tc.id, tc.servers, tc.path, resp); r.Status != check.Fail {
			t.Errorf("nginx, %s: want fail, got %+v", tc.name, r)
		}
	}
	for _, tc := range []struct{ name, vhost, after string }{
		{"Require local with Require all granted", "<Location /metrics>\n Require local\n Require all granted\n</Location>", ""},
		{"Require ip with a wider network", "<Location /metrics>\n Require ip 127.0.0.1 203.0.113.0/24\n</Location>", ""},
		{"restriction only in a comment", "# <Location /metrics>\n#  Require local\n# </Location>", ""},
		{"longer path restricted", "<Location /metrics/internal>\n Require local\n</Location>", ""},
		{"restriction in another virtual host", "", "<VirtualHost *:443>\n ServerName other.example.test\n <Location /metrics>\n  Require local\n </Location>\n</VirtualHost>\n"},
		{"RequireAny mixing a wider grant", "<Location /metrics>\n <RequireAny>\n  Require local\n  Require valid-user\n </RequireAny>\n</Location>", ""},
		{"Satisfy Any", "<Location /metrics>\n Order deny,allow\n Deny from all\n Allow from 127.0.0.1\n Satisfy Any\n</Location>", ""},
		{"legacy Allow with a wider network", "<Location /metrics>\n Order deny,allow\n Deny from all\n Allow from 127.0.0.1 203.0.113.0/24\n</Location>", ""},
		{"legacy Allow without Deny from all", "<Location /metrics>\n Order deny,allow\n Allow from 127.0.0.1\n</Location>", ""},
		{"legacy Allow from all", "<Location /metrics>\n Order allow,deny\n Allow from all\n Allow from 127.0.0.1\n</Location>", ""},
		{"later LocationMatch opens the path", "<Location /metrics>\n Require local\n</Location>\n<LocationMatch \"^/met\">\n Require all granted\n</LocationMatch>", ""},
		{"restriction inside an unrelated IfModule", "<IfModule mod_never.c>\n<Location /metrics>\n Require local\n</Location>\n</IfModule>", ""},
	} {
		if r := apaProbe(t, tc.vhost, tc.after); r.Status != check.Fail {
			t.Errorf("Apache, %s: want fail, got %+v", tc.name, r)
		}
	}
}

// The restrictions the checks document, and their close relatives, pass.
func TestLocalOnlyDocumentedFixPasses(t *testing.T) {
	for _, tc := range []struct{ name, id, body, path string }{
		{"exact location", "WEB-EXP-013", "location = /metrics { allow 127.0.0.1; deny all; proxy_pass http://127.0.0.1:9100; }", "/metrics"},
		{"prefix location with loopback networks", "WEB-EXP-013", "location /metrics { allow 127.0.0.0/8; allow ::1; deny all; }\nlocation ~ \\.php$ { fastcgi_pass unix:/run/php.sock; }", "/metrics"},
		{"parent prefix", "WEB-EXP-015", "location /actuator { allow 127.0.0.1; deny all; }", "/actuator/env"},
		{"status page", "WEB-EXP-006", "location = /nginx_status { stub_status; allow 127.0.0.1; deny all; }", "/nginx_status"},
	} {
		resp := metricsBody
		switch tc.id {
		case "WEB-EXP-015":
			resp = envBody
		case "WEB-EXP-006":
			resp = plain("Active connections: 1")
		case "WEB-EXP-014":
			resp = html("<html><title>/debug/pprof/</title><body>Types of profiles available:</body></html>")
		}
		r := ngxProbe(t, tc.id, ngxShop(tc.body), tc.path, resp)
		if r.Status != check.Pass || !strings.Contains(strings.Join(r.Evidence, " "), "restriction: ") {
			t.Errorf("nginx, %s: want pass with the restriction as evidence, got %+v", tc.name, r)
		}
	}
	for _, tc := range []struct{ name, vhost, after string }{
		{"Require local in the virtual host", "<Location /metrics>\n Require local\n</Location>", ""},
		{"Require local in the main configuration", "", "<Location /metrics>\n Require local\n</Location>\n"},
		{"Require ip loopback", "<Location /metrics>\n Require ip 127.0.0.1 ::1\n</Location>", ""},
		{"RequireAny of loopback grants", "<Location /metrics>\n <RequireAny>\n  Require local\n  Require ip 127.0.0.0/8\n </RequireAny>\n</Location>", ""},
		{"legacy deny,allow", "<Location /metrics>\n Order deny,allow\n Deny from all\n Allow from 127.0.0.1\n</Location>", ""},
		{"legacy allow,deny", "<Location /metrics>\n Order allow,deny\n Allow from 127.0.0.1\n</Location>", ""},
	} {
		r := apaProbe(t, tc.vhost, tc.after)
		if r.Status != check.Pass || !strings.Contains(strings.Join(r.Evidence, " "), "restriction: ") {
			t.Errorf("Apache, %s: want pass with the restriction as evidence, got %+v", tc.name, r)
		}
	}
}

func TestLoopbackOnly(t *testing.T) {
	for v, want := range map[string]bool{
		"127.0.0.1": true, "127.0.0.0/8": true, "127.1.2.3/32": true, "::1": true, "::1/128": true,
		"127.0.0.1/0": false, "127.0.0.0/7": false, "::1/64": false, "::/0": false, "all": false,
		"203.0.113.0/24": false, "0.0.0.0/0": false, "unix:": false, "localhost": false, "": false,
	} {
		if got := loopbackOnly(v, false); got != want {
			t.Errorf("loopbackOnly(%q) = %v, want %v", v, got, want)
		}
	}
	for _, v := range []string{"localhost", "127", "127.0.0."} {
		if !loopbackOnly(v, true) {
			t.Errorf("Apache value %q is loopback", v)
		}
	}
}

const (
	ngxMetricsLocal = "location /metrics { allow 127.0.0.1; deny all; proxy_pass http://127.0.0.1:9100; }"
	ngxMetricsOpen  = "location /metrics { proxy_pass http://127.0.0.1:9100; }"
	apaMetricsLocal = "<Location /metrics>\n Require local\n</Location>"
)

// denyRead is a system on which one file exists but cannot be read.
type denyRead struct {
	*sys.Fake
	path string
}

func (d denyRead) ReadFile(ctx context.Context, p string) (sys.ReadResult, error) {
	if p == d.path {
		return sys.ReadResult{}, errors.New("permission denied")
	}
	return d.Fake.ReadFile(ctx, p)
}

// apaFiles runs WEB-EXP-013 against an Apache with the given site file.
func apaFiles(sites string) *sys.Fake {
	f := webFake(sites, map[string]sys.HTTPResponse{
		"https://" + shop + "/": html("<html>ok</html>"), "https://" + shop + "/metrics": metricsBody})
	f.Files["/etc/apache2/apache2.conf"] = apaMain
	return f
}

// The second read-back round: the restricted block was judged alone. Each
// case answered "local-only" before and must fail.
func TestLocalOnlyEveryBlockOnThePort(t *testing.T) {
	const m = "WEB-EXP-013"
	local := ngxShop(ngxMetricsLocal)
	for _, tc := range []struct{ name, id, servers, path string }{
		// W1: another block on the port serves the path openly.
		{"default server on a public address", m, "server {\n listen 203.0.113.5:443 default_server;\n server_name _;\n " + ngxMetricsOpen + "\n}\n" + local, "/metrics"},
		{"same name on the IPv6 wildcard", m, "server {\n listen [::]:443;\n server_name " + shop + ";\n " + ngxMetricsOpen + "\n}\n" + local, "/metrics"},
		{"another name on the port without the location", m, "server {\n listen 443 ssl;\n server_name other.example.test;\n location / { proxy_pass http://127.0.0.1:9100; }\n}\n" + local, "/metrics"},
		{"a listen line with a port range", m, "server {\n listen 203.0.113.5:440-450;\n server_name _;\n " + ngxMetricsOpen + "\n}\n" + local, "/metrics"},
		// W3: the allow lines do not see the real peer.
		{"set_real_ip_from in http", m, "set_real_ip_from 0.0.0.0/0;\nreal_ip_header X-Forwarded-For;\n" + local, "/metrics"},
		{"real_ip_header in the server", m, ngxShop("real_ip_header X-Real-IP;\n" + ngxMetricsLocal), "/metrics"},
		// W4: the refused request is handed to another location.
		{"error_page 403 in the location", m, ngxShop("location /metrics { allow 127.0.0.1; deny all; error_page 403 = @app; }\nlocation @app { proxy_pass http://127.0.0.1:9100; }"), "/metrics"},
		{"error_page 403 in the server", m, ngxShop("error_page 403 404 = @app;\n" + ngxMetricsLocal), "/metrics"},
		{"error_page 403 in http", m, "error_page 403 /index.php;\n" + local, "/metrics"},
		// W5: an exact location leaves the paths beneath it to another one.
		{"exact env location, actuator proxied", "WEB-EXP-015", ngxShop("location = /actuator/env { allow 127.0.0.1; deny all; }\nlocation /actuator { proxy_pass http://127.0.0.1:8080; }"), "/actuator/env"},
		{"exact metrics location, everything else proxied", m, ngxShop("location = /metrics { allow 127.0.0.1; deny all; }\nlocation / { proxy_pass http://127.0.0.1:9100; }"), "/metrics"},
		{"exact metrics location, server-level try_files", m, ngxShop("try_files $uri @app;\nlocation = /metrics { allow 127.0.0.1; deny all; }\nlocation @app { proxy_pass http://127.0.0.1:9100; }"), "/metrics"},
		{"exact metrics location, error_page 404 to a backend", m, ngxShop("error_page 404 = @app;\nlocation = /metrics { allow 127.0.0.1; deny all; }\nlocation @app { proxy_pass http://127.0.0.1:9100; }"), "/metrics"},
		// W6: an include that is not followed.
		{"include outside the nginx folders", m, ngxShop("include /opt/app/nginx-locations.conf;\n" + ngxMetricsLocal), "/metrics"},
		{"include outside the nginx folders in http", m, "include /opt/app/servers/*.conf;\n" + local, "/metrics"},
	} {
		resp := metricsBody
		if tc.id != m {
			resp = envBody
		}
		if r := ngxProbe(t, tc.id, tc.servers, tc.path, resp); r.Status != check.Fail {
			t.Errorf("nginx, %s: want fail, got %+v", tc.name, r)
		}
	}

	shopLocal := "<VirtualHost *:443>\n ServerName " + shop + "\n" + apaMetricsLocal + "\n</VirtualHost>\n"
	for _, tc := range []struct{ name, sites string }{
		// W1 and W2: another virtual host on the port is open.
		{"virtual host on a public address", shopLocal + "<VirtualHost 203.0.113.5:443>\n ServerName other.example.test\n ProxyPass /metrics http://127.0.0.1:9100/metrics\n</VirtualHost>\n"},
		{"earlier wildcard alias wins", "<VirtualHost *:443>\n ServerName first.example.test\n ServerAlias *.example.test\n</VirtualHost>\n" + shopLocal},
		{"virtual host without a port", shopLocal + "<VirtualHost 203.0.113.5>\n ServerName other.example.test\n</VirtualHost>\n"},
		// W3.
		{"RemoteIPHeader", "RemoteIPHeader X-Forwarded-For\n" + shopLocal},
		{"RemoteIPProxyProtocol", "<VirtualHost *:443>\n ServerName " + shop + "\n RemoteIPProxyProtocol On\n" + apaMetricsLocal + "\n</VirtualHost>\n"},
		{"RemoteIPInternalProxy", "RemoteIPInternalProxy 10.0.0.0/8\n" + shopLocal},
		{"ErrorDocument 403", "ErrorDocument 403 /app/denied\n" + shopLocal},
		// W6.
		{"Use of a macro", shopLocal + "Use OpenMetrics\n"},
		{"include outside the Apache folders", shopLocal + "Include /opt/app/apache.conf\n"},
		// Conditions that stay undecided.
		{"negated IfModule", "<VirtualHost *:443>\n ServerName " + shop + "\n<IfModule !mod_never.c>\n" + apaMetricsLocal + "\n</IfModule>\n</VirtualHost>\n"},
		{"IfDefine", "<VirtualHost *:443>\n ServerName " + shop + "\n<IfDefine LOCKED>\n" + apaMetricsLocal + "\n</IfDefine>\n</VirtualHost>\n"},
		{"IfModule of a module loaded only inside a condition", "<IfDefine X>\nLoadModule status_module modules/mod_status.so\n</IfDefine>\n<VirtualHost *:443>\n ServerName " + shop + "\n<IfModule mod_status.c>\n" + apaMetricsLocal + "\n</IfModule>\n</VirtualHost>\n"},
	} {
		if r := shopResult(t, "WEB-EXP-013", apaFiles(tc.sites)); r.Status != check.Fail {
			t.Errorf("Apache, %s: want fail, got %+v", tc.name, r)
		}
	}

	// W6: a configuration file that exists but cannot be read.
	f := apaFiles(shopLocal)
	f.Files["/etc/apache2/sites-enabled/zz-private.conf"] = "<VirtualHost *:443>\n ServerName other.example.test\n</VirtualHost>\n"
	if r := shopResult(t, "WEB-EXP-013", denyRead{f, "/etc/apache2/sites-enabled/zz-private.conf"}); r.Status != check.Fail {
		t.Errorf("Apache, unreadable site file: want fail, got %+v", r)
	}
	if c := readServerConf(context.Background(), denyRead{f, "/etc/apache2/sites-enabled/zz-private.conf"}, apacheKind); c.Complete {
		t.Error("Apache, unreadable site file: the configuration must not count as complete")
	}
	// More than 200 files: the rest is not read.
	f = apaFiles(shopLocal)
	for i := 0; i < 210; i++ {
		f.Files[fmt.Sprintf("/etc/apache2/sites-enabled/x%03d.conf", i)] = "# empty\n"
	}
	if c := readServerConf(context.Background(), f, apacheKind); c.Complete {
		t.Error("Apache, file limit reached: the configuration must not count as complete")
	}
	n := &sys.Fake{Files: map[string]string{"/etc/nginx/nginx.conf": "http {\n include /opt/app/tuning.conf;\n server_tokens off;\n}\n"}}
	// An include outside the folders read may override any setting: every
	// nginx check that finds nothing is undecided, not only local-only.
	if c := readServerConf(context.Background(), n, nginxKind); !c.Outside || !c.Complete {
		t.Errorf("nginx, include outside the folders read: want Outside and Complete, got %v %v", c.Outside, c.Complete)
	}
	if r := one(t, "WEB-NGX-001", n); r.Status != check.Incomplete {
		t.Errorf("WEB-NGX-001 with an include outside the folders read: want incomplete, got %+v", r)
	}
}

// Stock layouts pass: the status.conf Debian ships (with the <IfModule>
// wrapper of Debian 10 and without it as in Debian 12), a virtual host
// wrapped in <IfModule mod_ssl.c> as certbot writes it, and the restriction
// repeated in every server block on the port.
func TestLocalOnlyStockLayoutsPass(t *testing.T) {
	const location = "<Location /server-status>\n\tSetHandler server-status\n\tRequire local\n\t#Require ip 192.0.2.0/24\n</Location>\n\nExtendedStatus On\n\n<IfModule mod_proxy.c>\n\tProxyStatus On\n</IfModule>\n"
	vhost := "<VirtualHost *:443>\n ServerName " + shop + "\n</VirtualHost>\n"
	for name, tc := range map[string]struct{ status, sites string }{
		"Debian 12 status.conf":          {location, vhost},
		"Debian 10 status.conf":          {"<IfModule mod_status.c>\n" + location + "</IfModule>\n", vhost},
		"virtual host inside mod_ssl.c":  {location, "<IfModule mod_ssl.c>\n" + vhost + "</IfModule>\n"},
		"two virtual hosts on one port":  {location, vhost + "<VirtualHost 203.0.113.5:443>\n ServerName other.example.test\n</VirtualHost>\n"},
		"virtual host on another port":   {location, vhost + "<VirtualHost *:8443>\n ServerName other.example.test\n <Location /server-status>\n  Require all granted\n </Location>\n</VirtualHost>\n"},
		"restriction inside the wrapper": {"", "<IfModule mod_ssl.c>\n<VirtualHost *:443>\n ServerName " + shop + "\n" + location + "</VirtualHost>\n</IfModule>\n"},
	} {
		f := webFake(tc.sites, map[string]sys.HTTPResponse{
			"https://" + shop + "/": html("<html>ok</html>"), "https://" + shop + "/server-status": html("<html><title>Apache Status</title><h1>Apache Server Status for shop</h1></html>")})
		f.Files["/etc/apache2/apache2.conf"] = "IncludeOptional mods-enabled/*.load\nIncludeOptional mods-enabled/*.conf\nInclude ports.conf\nIncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n"
		f.Files["/etc/apache2/mods-enabled/status.load"] = "LoadModule status_module /usr/lib/apache2/modules/mod_status.so\n"
		f.Files["/etc/apache2/mods-enabled/ssl.load"] = "# Depends: setenvif mime socache_shmcb\nLoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so\n"
		f.Files["/etc/apache2/mods-enabled/status.conf"] = tc.status
		f.Files["/etc/apache2/ports.conf"] = "Listen 80\n<IfModule ssl_module>\n\tListen 443\n</IfModule>\n"
		r := shopResult(t, "WEB-EXP-006", f)
		if r.Status != check.Pass || !strings.Contains(strings.Join(r.Evidence, " "), "restriction: ") {
			t.Errorf("Apache, %s: want pass with the restriction as evidence, got %+v", name, r)
		}
	}
	for name, servers := range map[string]string{
		"restriction in every block on the port": "server {\n listen 443 ssl default_server;\n server_name _;\n " + ngxMetricsLocal + "\n}\n" + ngxShop(ngxMetricsLocal),
		"open block on another port":             "server {\n listen 8443 ssl;\n server_name other.example.test;\n " + ngxMetricsOpen + "\n}\n" + ngxShop(ngxMetricsLocal),
		"open block on a Unix socket":            "server {\n listen unix:/run/nginx-app.sock;\n " + ngxMetricsOpen + "\n}\n" + ngxShop(ngxMetricsLocal),
		"exact location beside static files":     ngxShop("root /var/www/shop;\nerror_page 500 502 503 504 /50x.html;\nlocation = /50x.html { root /usr/share/nginx/html; }\nlocation = /metrics { allow 127.0.0.1; deny all; proxy_pass http://127.0.0.1:9100; }"),
		"exact location above a restricted one":  ngxShop("location = /metrics { allow 127.0.0.1; deny all; }\nlocation /metrics { allow 127.0.0.1; allow ::1; deny all; }\nlocation / { proxy_pass http://127.0.0.1:9100; }"),
	} {
		r := ngxProbe(t, "WEB-EXP-013", servers, "/metrics", metricsBody)
		if r.Status != check.Pass || !strings.Contains(strings.Join(r.Evidence, " "), "restriction: ") {
			t.Errorf("nginx, %s: want pass with the restriction as evidence, got %+v", name, r)
		}
	}
}
