package web

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Regression tests for the independent review of 2026-12-09.

func plain(body string) sys.HTTPResponse {
	return sys.HTTPResponse{Status: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: body}
}

// A page that answers the loopback probe but is limited to local clients in
// the web server configuration passes, for every probe that has such a rule.
func TestExposureLocalOnlyLocation(t *testing.T) {
	site := func(loc string, resp map[string]sys.HTTPResponse) *sys.Fake {
		resp["https://"+shop+"/"] = html("<html>ok</html>")
		return &sys.Fake{Files: map[string]string{"/etc/nginx/nginx.conf": ngxMain, "/etc/nginx/sites-enabled/s": "server {\n listen 443 ssl;\n server_name " + shop + ";\n" + loc + "}\n"}, HTTPResp: resp}
	}
	metrics := func() map[string]sys.HTTPResponse {
		return map[string]sys.HTTPResponse{"https://" + shop + "/metrics": plain("# HELP http_requests_total Requests.\n# TYPE http_requests_total counter\n")}
	}
	pprof := func() map[string]sys.HTTPResponse {
		return map[string]sys.HTTPResponse{"https://" + shop + "/debug/pprof/": html("<title>/debug/pprof/</title>Types of profiles available")}
	}
	env := func() map[string]sys.HTTPResponse {
		return map[string]sys.HTTPResponse{"https://" + shop + "/actuator/env": {Status: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: `{"propertySources":[]}`}}
	}
	for _, tc := range []struct {
		name, id, loc string
		resp          map[string]sys.HTTPResponse
		want          check.Status
	}{
		{"metrics, the check's own fix", "WEB-EXP-013", " location = /metrics { allow 127.0.0.1; deny all; }\n", metrics(), check.Pass},
		{"metrics, no restriction", "WEB-EXP-013", " location = /metrics { proxy_pass http://127.0.0.1:9100; }\n", metrics(), check.Fail},
		{"metrics, restriction on another path", "WEB-EXP-013", " location /metrics-admin { allow 127.0.0.1; deny all; }\n", metrics(), check.Fail},
		{"metrics, restriction only in a comment", "WEB-EXP-013", " # location = /metrics { allow 127.0.0.1; deny all; }\n", metrics(), check.Fail},
		{"pprof, /debug/ denied to others", "WEB-EXP-014", " location /debug/ { allow 127.0.0.1; deny all; }\n", pprof(), check.Pass},
		{"pprof, open", "WEB-EXP-014", "", pprof(), check.Fail},
		{"actuator, local only", "WEB-EXP-015", " location /actuator { allow 127.0.0.1; deny all; }\n", env(), check.Pass},
		{"actuator, open", "WEB-EXP-015", "", env(), check.Fail},
	} {
		if r := one(t, tc.id, site(tc.loc, tc.resp)); r.Status != tc.want {
			t.Errorf("%s: want %s, got %+v", tc.name, tc.want, r)
		} else if tc.want == check.Pass && !strings.Contains(strings.Join(r.Evidence, " "), "restriction: ") {
			t.Errorf("%s: the restriction must be in the evidence, got %+v", tc.name, r)
		}
	}
	apache := webFake("<VirtualHost *:443>\n ServerName "+shop+"\n <Location /metrics>\n  Require local\n </Location>\n</VirtualHost>\n", metrics())
	apache.HTTPResp["https://"+shop+"/"] = html("<html>ok</html>")
	apache.Files["/etc/apache2/apache2.conf"] = apaMain
	if r := one(t, "WEB-EXP-013", apache); r.Status != check.Pass {
		t.Errorf("Apache Require local must pass, got %+v", r)
	}
}

func ngxStatus(t *testing.T, id, conf string, more ...string) check.Result {
	t.Helper()
	return one(t, id, ngx(conf, more...))
}

func TestNginxURIVarOnlyInRedirects(t *testing.T) {
	for _, tc := range []struct {
		line string
		want check.Status
	}{
		{"rewrite ^ /index.php?p=$uri last;", check.Pass},
		{"rewrite ^/old/(.*)$ /new/$uri break;", check.Pass},
		{"rewrite ^ /moved$uri permanent;", check.Fail},
		{"rewrite ^ /moved$uri redirect;", check.Fail},
		{"rewrite ^ https://www.example.test$uri;", check.Fail},
		{"rewrite ^ $scheme://www.example.test$uri last;", check.Fail},
		{"return 301 https://$host$uri;", check.Fail},
	} {
		if r := ngxStatus(t, "WEB-NGX-009", "http { server { listen 80; "+tc.line+" } }\n"); r.Status != tc.want {
			t.Errorf("%s: want %s, got %+v", tc.line, tc.want, r)
		}
	}
}

func TestOpenProxyJudgesTheAuthorityOnly(t *testing.T) {
	for _, tc := range []struct {
		line string
		want check.Status
	}{
		{"proxy_pass http://127.0.0.1:8080/vhosts/$host/;", check.Pass},
		{"proxy_pass http://backend/$http_host$request_uri;", check.Pass},
		{"proxy_pass http://$host:8080/app/;", check.Fail},
		{"proxy_pass $scheme://$http_host$request_uri;", check.Fail},
	} {
		if r := ngxStatus(t, "WEB-APA-012", "http { server { listen 80; location / { "+tc.line+" } } }\n"); r.Status != tc.want {
			t.Errorf("%s: want %s, got %+v", tc.line, tc.want, r)
		}
	}
}

func TestSessionTicketsJudgedPerTLSServer(t *testing.T) {
	const a = " server { listen 443 ssl; server_name a.example.test; ssl_certificate /etc/ssl/a.pem; %s }\n"
	conf := func(httpLevel, first, second string) string {
		return "http {\n " + httpLevel + "\n" + strings.Replace(a, "%s", first, 1) + strings.Replace(strings.Replace(a, "a.", "b.", 2), "%s", second, 1) + " server { listen 80; server_name c.example.test; }\n}\n"
	}
	for _, tc := range []struct {
		name, conf string
		want       check.Status
	}{
		{"http on, one server off", conf("ssl_session_tickets on;", "ssl_session_tickets off;", ""), check.Fail},
		{"http off, one server on", conf("ssl_session_tickets off;", "ssl_session_tickets on;", ""), check.Fail},
		{"unset at http, one server off", conf("", "ssl_session_tickets off;", ""), check.Fail},
		{"http off", conf("ssl_session_tickets off;", "", ""), check.Pass},
		{"http on, every TLS server off", conf("ssl_session_tickets on;", "ssl_session_tickets off;", "ssl_session_tickets off;"), check.Pass},
	} {
		r := ngxStatus(t, "WEB-NGX-013", tc.conf)
		if r.Status != tc.want {
			t.Errorf("%s: want %s, got %+v", tc.name, tc.want, r)
		}
		if tc.name == "http on, one server off" && !strings.Contains(strings.Join(r.Evidence, "\n"), "b.example.test") {
			t.Errorf("the server left on must be named, got %+v", r.Evidence)
		}
	}
}

func TestSecLevelJoinedToThePreviousToken(t *testing.T) {
	for _, list := range []string{"DEFAULT@SECLEVEL=0", "DEFAULT:@SECLEVEL=0", "HIGH:!aNULL@SECLEVEL=1"} {
		if got := weakCiphers(list); len(got) != 1 || !strings.Contains(got[0], "@seclevel=") {
			t.Errorf("%s: want the security level flagged, got %v", list, got)
		}
	}
	if got := weakCiphers("DEFAULT@SECLEVEL=2"); len(got) != 0 {
		t.Errorf("level 2 must pass, got %v", got)
	}
}

func TestDotFileRuleStockAndRedirectOnlyServers(t *testing.T) {
	const stock = "http {\n server {\n  listen 80 default_server;\n  listen [::]:80 default_server;\n  root /var/www/html;\n  index index.html index.htm index.nginx-debian.html;\n  server_name _;\n  location / { try_files $uri $uri/ =404; }\n }\n}\n"
	if r := ngxStatus(t, "WEB-NGX-007", stock, "/var/www/html/index.nginx-debian.html", "<h1>Welcome to nginx!</h1>"); r.Status != check.Pass {
		t.Errorf("stock Debian default site: want pass, got %+v", r)
	}
	if r := ngxStatus(t, "WEB-NGX-007", stock, "/var/www/html/.env", "KEY=lab-made-up-value"); r.Status != check.Fail {
		t.Errorf("default folder holding a dot file: want fail, got %+v", r)
	}
	if r := ngxStatus(t, "WEB-NGX-007", strings.Replace(stock, "/var/www/html", "/srv/shop/public", 1)); r.Status != check.Fail {
		t.Errorf("a real site without the rule: want fail, got %+v", r)
	}
	redirect := "http {\n server {\n  listen 80;\n  server_name shop.example.test;\n  root /srv/shop/public;\n  return 301 https://$host$request_uri;\n }\n}\n"
	if r := ngxStatus(t, "WEB-NGX-007", redirect); r.Status != check.Pass {
		t.Errorf("redirect-only server with a root: want pass, got %+v", r)
	}
}

func TestNginxTreeLimitsClearComplete(t *testing.T) {
	ctx := context.Background()
	// More files than one scan reads.
	many := ngx("http { include /etc/nginx/conf.d/*.conf; }\n")
	for i := 0; i < 205; i++ {
		many.Files[fmt.Sprintf("/etc/nginx/conf.d/%03d.conf", i)] = "server { listen 80; }\n"
	}
	if c := readServerConf(ctx, many, nginxKind); c.Complete {
		t.Error("the file limit must clear Complete")
	}
	// Includes nested deeper than the limit.
	deep := ngx("include /etc/nginx/d0.conf;\n")
	for i := 0; i < 20; i++ {
		deep.Files[fmt.Sprintf("/etc/nginx/d%d.conf", i)] = fmt.Sprintf("include /etc/nginx/d%d.conf;\n", i+1)
	}
	deep.Files["/etc/nginx/d20.conf"] = "server_tokens off;\n"
	if c := readServerConf(ctx, deep, nginxKind); c.Complete {
		t.Error("the depth limit must clear Complete")
	}
	// An include that exists but cannot be read.
	denied := deniedFile{ngx("http { include /etc/nginx/conf.d/*.conf; }\n", "/etc/nginx/conf.d/secret.conf", "server_tokens on;\n"), "/etc/nginx/conf.d/secret.conf"}
	if c := readServerConf(ctx, denied, nginxKind); c.Complete {
		t.Error("an unreadable include must clear Complete")
	}
	if r := check.Get("WEB-NGX-001").Run(ctx, deniedFile{ngx("http { server_tokens off; include /etc/nginx/conf.d/*.conf; }\n", "/etc/nginx/conf.d/secret.conf", "x;\n"), "/etc/nginx/conf.d/secret.conf"}); len(r) != 1 || r[0].Status != check.Incomplete {
		t.Errorf("a dependent check must report incomplete, got %+v", r)
	}
	// An include that names a file that does not exist reads nothing less.
	if c := readServerConf(ctx, ngx("http { include /etc/nginx/missing.conf; server_tokens off; }\n"), nginxKind); !c.Complete {
		t.Error("a missing optional file must not clear Complete")
	}
}

// deniedFile refuses one path with a permission error.
type deniedFile struct {
	*sys.Fake
	path string
}

func (u deniedFile) ReadFile(ctx context.Context, p string) (sys.ReadResult, error) {
	if p == u.path {
		return sys.ReadResult{}, fs.ErrPermission
	}
	return u.Fake.ReadFile(ctx, p)
}

func TestNginxLuaBlockStringsDoNotBreakParsing(t *testing.T) {
	conf := "http {\n server {\n  listen 80;\n  content_by_lua_block {\n   local a = \"}\" " + "-" + "- a } in a comment\n   local b = [[ } ]]\n   ngx.say('}', a, b, {1, 2})\n  }\n  server_tokens off;\n }\n}\n"
	c := readServerConf(context.Background(), ngx(conf), nginxKind)
	if !c.Complete || len(c.directive("server_tokens")) != 1 {
		t.Errorf("Lua strings with braces must not break parsing: complete=%v lines=%+v", c.Complete, c.Lines)
	}
	if c := readServerConf(context.Background(), ngx("http { content_by_lua_block { local a = { }\n"), nginxKind); c.Complete {
		t.Error("an unclosed Lua block must clear Complete")
	}
}

func TestAlpinePHPFPMPool(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{"/etc/php83/php-fpm.d/www.conf": "[www]\nlisten = 9000\n"}}
	if r := one(t, "WEB-PHP-006", f); r.Status != check.Fail {
		t.Errorf("Alpine pool on every address: want fail, got %+v", r)
	}
	f.Files["/etc/php83/php-fpm.d/www.conf"] = "[www]\nlisten = 127.0.0.1:9000\n"
	if r := one(t, "WEB-PHP-006", f); r.Status != check.Pass {
		t.Errorf("Alpine pool on loopback: want pass, got %+v", r)
	}
	if got := fpmIniFor("/etc/php83/php-fpm.d/www.conf"); got != "/etc/php83/php.ini" {
		t.Errorf("Alpine php.ini: got %s", got)
	}
}
