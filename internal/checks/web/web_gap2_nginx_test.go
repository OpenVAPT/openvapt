package web

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

type confCase struct {
	conf string
	want check.Status
}

func runConfCases(t *testing.T, id, before, after string, cases []confCase) {
	t.Helper()
	for _, tc := range cases {
		if r := one(t, id, ngx(before+tc.conf+after)); r.Status != tc.want {
			t.Errorf("%s: %s: want %s, got %s %v", id, tc.conf, tc.want, r.Status, r.Evidence)
		}
	}
}

func TestNginxAccessListWithoutDenyAll(t *testing.T) {
	runConfCases(t, "WEB-NGX-014", "http { server { listen 80; ", " } }", []confCase{
		{"location /admin { allow 192.0.2.0/24; }", check.Fail},
		{"location /admin { deny 192.0.2.9; allow 192.0.2.0/24; }", check.Fail},
		{"allow 192.0.2.0/24; location / { root /a; }", check.Fail}, // judged once, at the server
		{"location /a { limit_except GET { allow 192.0.2.1; } }", check.Fail},
		{"location /admin { allow 192.0.2.0/24; deny all; }", check.Pass},
		{"location /admin { deny all; allow 192.0.2.0/24; }", check.Pass}, // refuses everybody
		{"location /admin { allow 192.0.2.0/24; deny 0.0.0.0/0; deny ::/0; }", check.Pass},
		{"location / { deny 192.0.2.9; allow all; }", check.Pass},             // block list
		{"location / { allow 192.0.2.9; deny 192.0.2.0/24; }", check.Pass},    // exception in a block list
		{"allow 192.0.2.0/24; deny all; location / { root /a; }", check.Pass}, // inherited
		// A lower level that sets any line of its own loses the inherited deny.
		{"allow 192.0.2.0/24; deny all; location /x { allow 198.51.100.7; }", check.Fail},
		{"location /x { allow 192.0.2.1; auth_basic Staff; }", check.Pass},
		{"location /x { satisfy any; allow 192.0.2.1; auth_request /auth; }", check.Pass},
		{"auth_basic Staff; location /x { allow 192.0.2.1; }", check.Pass},
		{"auth_basic Staff; location /x { allow 192.0.2.1; auth_basic off; }", check.Fail},
		// One protected location does not close the rest of the site.
		{"satisfy any; allow 192.0.2.1; location /x { auth_basic Staff; }", check.Fail},
		{"allow 192.0.2.1; location / { root /a; } location /x { auth_basic Staff; }", check.Fail},
		{"allow 192.0.2.1; location / { auth_basic Staff; } location /x { allow 192.0.2.1; deny all; }", check.Pass},
		{"allow 192.0.2.1; location / { auth_basic Staff; } location = /auth { internal; proxy_pass http://127.0.0.1:1; }", check.Pass},
		// One address family of two.
		{"listen [::]:80; location /x { allow 192.0.2.0/24; deny 0.0.0.0/0; }", check.Fail},
		{"location /x { allow 192.0.2.0/24; deny ::/0; }", check.Fail},
		{"location /x { allow 192.0.2.0/24; deny 0.0.0.0/0; }", check.Pass}, // the server listens on IPv4 only
		{"set_real_ip_from 198.51.100.0/24; location /x { allow 192.0.2.0/24; deny 0.0.0.0/0; }", check.Fail},
		{"listen [::]:80; location /x { allow 192.0.2.0/24; deny 0.0.0.0/0; deny ::/0; }", check.Pass},
		{"listen [::]:80; deny ::/0; location / { root /a; }", check.Pass}, // refuses IPv6, names nobody
		{"location /x { allow 192.0.2.1; auth_basic_user_file /etc/nginx/.htpasswd; }", check.Fail},
		{"location / { root /a; }", check.Pass},
	})
	for conf, want := range map[string]check.Status{
		"http { allow 192.0.2.0/24; server { listen 80; } }":                                        check.Fail,
		"stream { server { listen 3306; allow 192.0.2.0/24; proxy_pass 127.0.0.1:3307; } }":         check.Fail,
		"rtmp { server { application live { allow publish 127.0.0.1; } } }":                         check.Pass, // another module's syntax
		"http { server { listen 127.0.0.1:81; location /s { allow 192.0.2.1; } } }":                 check.Pass, // not reachable
		"http { server { listen 80; allow 192.0.2.1; location / { root /a; } location /b { } } }\n": check.Fail,
	} {
		r := one(t, "WEB-NGX-014", ngx(conf))
		if r.Status != want || want == check.Fail && len(r.Evidence) != 1 {
			t.Errorf("%s: want %s with one line, got %s %v", conf, want, r.Status, r.Evidence)
		}
	}
}

func TestNginxReturnAheadOfAccessRules(t *testing.T) {
	runConfCases(t, "WEB-NGX-014", "http { server { listen 80; location /x { ", " } } }", []confCase{
		{`allow 192.0.2.1; deny all; return 200 "internal";`, check.Fail},
		{"allow 192.0.2.1; deny all; return 302 http://192.0.2.5/console;", check.Fail},
		{"deny 192.0.2.1; return https://www.example.test/files;", check.Fail},
		{"deny all; return 404;", check.Pass},
		{"allow 192.0.2.1; deny all; return 403;", check.Pass},
		{"allow 192.0.2.1; deny all; return 301 https://$host$request_uri;", check.Pass},
		{"allow 192.0.2.1; deny all; return 301 /admin/;", check.Pass}, // stays on the site
		{"allow 192.0.2.1; deny all; return 301 $scheme://${host}/admin/;", check.Pass},
		{"allow 192.0.2.1; deny all; return 301 //192.0.2.5/admin/;", check.Fail},
		{"allow 192.0.2.1; deny all; return 200;", check.Pass}, // no text
		{"allow all; return 200 ok;", check.Pass},
		{"return 200 ok;", check.Pass},
		{"allow 192.0.2.1; deny all; if ($request_method = OPTIONS) { return 204; } root /a;", check.Pass},
	})
}

// return runs before the access phase, also for an inherited list. The stream
// part checks the list first and has no such gap.
func TestNginxReturnUnderInheritedList(t *testing.T) {
	const list = "allow 192.0.2.0/24; deny all; "
	for conf, want := range map[string]check.Status{
		"http { server { listen 80; " + list + "location /x { return 200 internal; } } }":                                   check.Fail,
		"http { " + list + "server { listen 80; location /x { return 200 internal; } } }":                                   check.Fail,
		"http { server { listen 80; " + list + "location /x { allow all; return 200 internal; } } }":                        check.Pass,
		"http { server { listen 80; " + list + "location = /robots.txt { return 200 \"User-agent: *\"; } } }":               check.Pass,
		"http { server { listen 80; " + list + "if ($request_method = OPTIONS) { return 204; } location / { root /a; } } }": check.Pass,
		"stream { server { listen 3306; " + list + "return internal; } }":                                                   check.Pass,
	} {
		if r := one(t, "WEB-NGX-014", ngx(conf)); r.Status != want {
			t.Errorf("%s: want %s, got %s %v", conf, want, r.Status, r.Evidence)
		}
	}
}

// An include outside the folders that are read may hold anything: nothing
// found is Incomplete, and what was found still fails.
func TestNginxIncludeOutsideIsIncomplete(t *testing.T) {
	const bad = "server { listen 80; location /a { alias /srv/a/; } location /b { allow 192.0.2.1; } location ~ ^/u/([^/]+)$ { return 302 /p/$1; } " +
		"location /c { proxy_pass http://$arg_h; proxy_set_header Host $http_host; } } "
	for _, id := range []string{"WEB-NGX-008", "WEB-NGX-014", "WEB-NGX-015", "WEB-NGX-016", "WEB-NGX-017", "WEB-NGX-018", "WEB-APA-012"} {
		if r := one(t, id, ngx("http { include /www/server/panel/vhost/nginx/*.conf; }")); r.Status != check.Incomplete {
			t.Errorf("%s: want incomplete, got %+v", id, r)
		}
		if id == "WEB-NGX-017" || id == "WEB-NGX-018" {
			continue
		}
		if r := one(t, id, ngx("http { "+bad+"include /www/server/panel/vhost/nginx/*.conf; }")); r.Status != check.Fail {
			t.Errorf("%s: a finding must stay a finding, got %+v", id, r)
		}
	}
}

// A key in the query string of a proxy target never reaches the report.
func TestNginxEvidenceHoldsNoQuery(t *testing.T) {
	const q = "?api_key=synthetic-key-1"
	for id, conf := range map[string]string{
		"WEB-APA-012": "location /f { proxy_pass http://$arg_host/" + q + "; }",
		"WEB-NGX-009": "location /f { proxy_pass http://127.0.0.1:1$uri" + q + "; }",
		"WEB-NGX-015": "location ~ ^/u/([^/]+)$ { proxy_pass http://127.0.0.1:1/$1" + q + "; }",
		"WEB-NGX-016": "location /f { proxy_set_header Host $http_host; proxy_pass http://127.0.0.1:1/" + q + "; }",
		"WEB-NGX-018": "resolver 8.8.8.8; location /f { proxy_pass http://$pool/" + q + "; }",
	} {
		r := one(t, id, ngx("http { server { listen 80; "+conf+" } }"))
		if s := strings.Join(r.Evidence, " "); r.Status != check.Fail || strings.Contains(s, "synthetic-key") || !strings.Contains(s, "proxy_pass") {
			t.Errorf("%s: %s %s", id, r.Status, s)
		}
	}
}

func TestNginxAccessListWithUnreadInclude(t *testing.T) {
	conf := "http { server { listen 80; location /x { allow 192.0.2.1; include %; } } }"
	f := ngx(strings.Replace(conf, "%", "/srv/shared/deny.conf", 1))
	if r := one(t, "WEB-NGX-014", f); r.Status != check.Incomplete {
		t.Errorf("an include outside the folders may hold deny all: %+v", r)
	}
	f = ngx(strings.Replace(conf, "%", "snippets/deny.conf", 1), "/etc/nginx/snippets/deny.conf", "deny all;\n")
	if r := one(t, "WEB-NGX-014", f); r.Status != check.Pass {
		t.Errorf("deny all from an include counts: %+v", r)
	}
}

func TestNginxCaptureWithLineBreak(t *testing.T) {
	runConfCases(t, "WEB-NGX-015", "http { server { listen 80; ", " } }", []confCase{
		{"location ~ ^/u/([^/]+)$ { return 302 /user/$1; }", check.Fail},
		{"location ~ ^/u/([^/]+)$ { return https://$1.example.test/; }", check.Fail},
		{"location ~* \"^/u/(?<who>[^/]{1,20})$\" { add_header X-User $who; }", check.Fail},
		{"location ~ ^/u/(?<who>[^/]+)$ { add_header X-User ${who}x; }", check.Fail},
		{"location ~ ^/u/(\\w+)/([a-z\\s]+)$ { proxy_set_header X-Tag $2; }", check.Fail},
		{"location ~ ^/u/([^/]+)/ { proxy_pass http://127.0.0.1:3000/$1; }", check.Fail},
		{"if ($uri ~* \"^/old/([^/]+)\") { return 301 /new/$1; }", check.Fail},
		{"rewrite ^/old/(?<rest>[^/]+)$ /new/$rest permanent;", check.Fail},
		// A dot, a plain class and an excluded line break do not admit one.
		{"location ~ ^/u/(.*)$ { return 302 /user/$1; }", check.Pass},
		{"location ~ ^/u/([a-z0-9-]+)$ { return 302 /user/$1; }", check.Pass},
		{"location ~ ^/u/([^/\\r\\n]+)$ { return 302 /user/$1; }", check.Pass},
		{"location ~ ^/u/([^/]+)/(\\d+)$ { return 302 /user/$2; }", check.Pass},
		// nginx encodes numbered captures in a rewrite that redirects.
		{"rewrite ^/old/([^/]+)$ /new/$1 permanent;", check.Pass},
		{"rewrite ^/old/(?<rest>[^/]+)$ /new/$rest last;", check.Pass},
		// Neither the raw request line nor a header can hold a line break.
		{"if ($request_uri ~ ^/old/([^/]+)) { return 301 /new/$1; }", check.Pass},
		{"if ($host ~ ^([^.]+)\\.example\\.test$) { return 301 https://www.example.test/$1; }", check.Pass},
		// Which expression set $1 is not certain.
		{"location ~ ^/u/([^/]+)$ { rewrite ^/u/(\\w+)$ /$1 break; add_header X-U $1; }", check.Pass},
		{"location ~ ^/u/([^/]+)$ { if ($arg_a ~ (x)) { set $b 1; } add_header X-U $1; }", check.Pass},
		// A response body is not a header; a mapped value is not followed.
		{"location ~ ^/u/([^/]+)$ { return 200 \"$1\"; }", check.Pass},
		{"location ~ ^/u/([^/]+)$ { return 302 /user/$clean; }", check.Pass},
		{"location ~ ^/(?!a)([^/]+)$ { return 302 /user/$1; }", check.Pass}, // look-around is not judged
		{"location /u/ { return 302 /user/; }", check.Pass},
	})
}

func TestNginxClientChosenProxyHost(t *testing.T) {
	runConfCases(t, "WEB-APA-012", "http { resolver 127.0.0.53; server { listen 80; ", " } }", []confCase{
		{"location /f { proxy_pass http://$arg_host/; }", check.Fail},
		{"location /f { proxy_pass $http_x_target; }", check.Fail},
		{"location /f { proxy_pass http://${cookie_backend}$request_uri; }", check.Fail},
		{"location /f { proxy_pass http://127.0.0.1:$arg_port; }", check.Fail},
		{"location ~ ^/f/(.*)$ { proxy_pass http://$1; }", check.Fail},
		{"location ~ ^/f/([^/]+)/(.*)$ { proxy_pass https://$1/$2; }", check.Fail},
		{"location ~ ^/f/([^/]+)/ { proxy_pass http://$1.example.test; }", check.Fail}, // a ? in the capture ends the host
		{"location ~ ^/f(.*)$ { proxy_pass http://backend$1; }", check.Fail},           // /f.example.test
		{"location / { proxy_pass http:/$request_uri; }", check.Fail},
		// Variable names have no case.
		{"location /f { proxy_pass http://$arg_Host/; }", check.Fail},
		{"location /f { proxy_pass $http_X_Target; }", check.Fail},
		{"location /f { proxy_pass http://$Http_Host; }", check.Fail},
		{"location ~ ^/f/(?<Up>.*)$ { proxy_pass http://$up; }", check.Fail},
		{"location /f { if ($ARG_host !~ ^(a|b)$) { return 403; } proxy_pass http://$arg_Host; }", check.Pass},
		// Captures from the host name.
		{"server_name ~^(?<app>.+)\\.dev\\.test$; location / { proxy_pass http://$app; }", check.Fail},
		{"server_name ~^(.+)\\.dev\\.test$; location / { proxy_pass http://$1:3000; }", check.Fail},
		{"server_name ~^(?<app>[a-z0-9-]+)\\.dev\\.test$; location / { proxy_pass http://$app; }", check.Pass},
		{"server_name ~^(?<app>.+)\\.dev\\.test$; location / { proxy_pass http://$app.apps.example.test; }", check.Pass},
		{"server_name ~^(?<app>.+)\\.dev\\.test$; location / { if ($app !~ ^(a|b)$) { return 404; } proxy_pass http://$app; }", check.Pass},
		// An optional path is no host.
		{"location ~ ^/api(/.*|)$ { proxy_pass http://backend$1; }", check.Pass},
		{"location ~ ^/api((?:/.*)?)$ { proxy_pass http://backend$1; }", check.Pass},
		{"location ~ ^/api(/?.*)$ { proxy_pass http://backend$1; }", check.Fail},
		{"location / { proxy_pass http://127.0.0.1:3000$request_uri; }", check.Pass},
		{"location ~ ^(/api/.*)$ { proxy_pass http://backend$1; }", check.Pass},
		{"location ~ ^/f/(a|b)/ { proxy_pass http://$1; }", check.Pass},
		{"location ~ ^/f/([a-z]+)/ { proxy_pass http://$1.example.test; }", check.Pass},
		{"location ~ ^/f/([\\w.-]+)/ { proxy_pass http://$1.example.test; }", check.Pass},
		{"location ~ ^/f/(.*)$ { proxy_pass http://127.0.0.1:3000/$1; }", check.Pass},
		{"location /f { proxy_pass http://127.0.0.1/$arg_page; }", check.Pass},
		{"location ~ ^/f/(.*)$ { internal; proxy_pass http://$1; }", check.Pass},
		{"location /f { proxy_pass http://$pool; }", check.Pass}, // from a map
		{"location /f { if ($arg_host !~ ^(a|b)$) { return 403; } proxy_pass http://$arg_host; }", check.Pass},
		{"location /f { allow 192.0.2.1; deny all; proxy_pass http://$arg_host; }", check.Pass},
		{"location /f { auth_basic Staff; proxy_pass http://$arg_host; }", check.Pass},
	})
}

func TestNginxRawHostHeader(t *testing.T) {
	runConfCases(t, "WEB-NGX-016", "http { server { listen 80; ", " } }", []confCase{
		{"location / { proxy_pass http://127.0.0.1:1; proxy_set_header Host $http_host; }", check.Fail},
		{"location / { proxy_pass http://127.0.0.1:1; proxy_set_header Host $Http_Host; }", check.Fail},
		{"proxy_set_header host ${http_host}; location / { proxy_pass http://127.0.0.1:1; }", check.Fail},
		{"location / { proxy_pass http://127.0.0.1:1; proxy_set_header Host $host; }", check.Pass},
		{"location / { proxy_pass http://127.0.0.1:1; }", check.Pass},
		{"location / { proxy_pass http://127.0.0.1:1; proxy_set_header X-Forwarded-Host $http_host; }", check.Pass},
		{"proxy_set_header Host $http_host; location / { proxy_pass http://127.0.0.1:1; proxy_set_header Host $host; }", check.Pass},
		{"proxy_set_header Host $http_host; location / { root /a; }", check.Pass}, // passes nothing on
	})
}

func TestNginxLogging(t *testing.T) {
	for conf, want := range map[string]check.Status{
		"http { access_log off; server { listen 80; root /a; } }":                                                                 check.Fail,
		"http { server { listen 80; access_log off; root /a; } }":                                                                 check.Fail,
		"http { server { listen 80; access_log /dev/null; root /a; } }":                                                           check.Fail,
		"error_log off; http { server { listen 80; } }":                                                                           check.Fail,
		"http { error_log /dev/null crit; server { listen 80; } }":                                                                check.Fail,
		"http { error_log /var/log/nginx/e.log debug; server { listen 80; } }":                                                    check.Fail,
		"http { server { listen 80; location / { access_log off; proxy_pass http://127.0.0.1:1; } } }":                            check.Fail,
		"http { server { listen 80; location / { access_log off; proxy_pass http://127.0.0.1:1; } location /b { root /a; } } }":   check.Fail,
		"http { server { listen 80; location / { access_log off; root /a; } } }":                                                  check.Fail,
		"http { server { listen 80; location / { access_log off; root /a; } location ~ php$ { fastcgi_pass 127.0.0.1:9000; } } }": check.Pass, // the application is logged
		"http { server { listen 80; location / { access_log off; return 301 https://$host$request_uri; } } }":                     check.Pass,
		"http { server { listen 80; root /a; } }":                                                                                 check.Pass, // on by default
		"http { access_log off; server { listen 80; access_log /var/log/nginx/a.log; } }":                                         check.Pass,
		"http { server { listen 80; location = /favicon.ico { access_log off; error_log /dev/null; } } }":                         check.Pass,
		"http { server { listen 80; access_log off; location / { access_log /var/log/nginx/a.log; } } }":                          check.Pass,
		"http { server { listen 80; access_log off; return 301 https://$host$request_uri; } }":                                    check.Pass,
		"http { server { listen 127.0.0.1:8080; access_log off; location /s { stub_status; } } }":                                 check.Pass,
		"error_log /var/log/nginx/error.log warn; http { access_log /var/log/nginx/a.log; server { listen 80; } }":                check.Pass,
		"http { access_log syslog:server=unix:/dev/log main; error_log stderr; server { listen 80; } }":                           check.Pass,
		"http { access_log /var/log/nginx/a.log; server { listen 80; access_log /var/log/nginx/b.log main if=$ok; } }":            check.Pass,
		"http { server { listen 80; error_log /var/log/nginx/debug.example.test.log; location / { proxy_pass a; } } } ":           check.Pass,
	} {
		if r := one(t, "WEB-NGX-017", ngx(conf)); r.Status != want {
			t.Errorf("%s: want %s, got %s %v", conf, want, r.Status, r.Evidence)
		}
	}
}

func TestApacheAccessLog(t *testing.T) {
	const a, b = "<VirtualHost *:80>\nServerName a.example.test\n", "<VirtualHost *:443>\nServerName b.example.test\n"
	const end, log = "</VirtualHost>\n", "CustomLog logs/a.log combined\n"
	for conf, want := range map[string]check.Status{
		a + end + b + end:                                                          check.Fail,
		a + log + end + b + end:                                                    check.Fail, // the second has none
		a + "CustomLog /dev/null common\n" + end:                                   check.Fail,
		log + a + "CustomLog /dev/null common\n" + end:                             check.Fail, // the main log is not used then
		log + a + "CustomLog /dev/null common\n" + log + end:                       check.Pass,
		"CustomLog /dev/null common\n" + a + end:                                   check.Fail,
		"GlobalLog logs/g.log common\n" + a + "CustomLog /dev/null common\n" + end: check.Pass,
		a + "Redirect /home /\n" + end:                                             check.Fail,
		a + "Redirect 301 \"/\" https://b.example.test/\n" + end + b + log + end:   check.Pass,
		a + "RedirectMatch ^/(.*)$ https://b.example.test/$1\n" + end:              check.Pass,
		a + "RedirectMatch 404 .*\n" + end:                                         check.Fail,
		a + "RedirectMatch ^/old https://b.example.test/\n" + end:                  check.Fail,
		a + "RewriteEngine on\nRewriteCond %{SERVER_NAME} =a.example.test\nRewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]\n" + end: check.Pass,
		a + "RewriteEngine on\nRewriteCond %{HTTP_HOST} ^www\nRewriteRule ^(.*)$ https://a.example.test$1 [R=301,L]\n" + end:                                check.Fail, // one of two names
		a + "RewriteEngine on\nRewriteRule ^(.*)$ /index.php [L]\n" + end:                                                                                   check.Fail,
		a + "RewriteRule ^ https://a.example.test/ [R]\n" + end:                                                                                             check.Fail, // the engine is off
		a + "<Location /x>\nRedirect / https://b.example.test/\n</Location>\n" + end:                                                                        check.Fail,
		"Listen 80\n":           check.Fail,
		log + a + end + b + end: check.Pass, // inherited
		a + "GlobalLog logs/g.log combined\n" + end + b:                                                                     check.Pass,
		a + log + end + b + "TransferLog logs/b\n" + end:                                                                    check.Pass,
		"<IfModule log_config_module>\n" + log + "</IfModule>\n" + a + end:                                                  check.Pass,
		a + "Redirect permanent / https://b.example.test/\n" + end + b + log + end:                                          check.Pass,
		a + "Use SiteLog a\n" + end:                                                                                         check.Incomplete,
		a + "Include conf-extra/log.conf\n" + end:                                                                           check.Incomplete,
		"Include /srv/shared/log.conf\n" + a + end:                                                                          check.Incomplete,
		a + "SSLEngine on\nInclude /etc/letsencrypt/options-ssl-apache.conf\nRedirect /old https://b.example.test/\n" + end: check.Fail,
	} {
		f := &sys.Fake{Files: map[string]string{"/etc/apache2/apache2.conf": conf, "/etc/letsencrypt/options-ssl-apache.conf": "SSLHonorCipherOrder off\n"},
			Infos: map[string]sys.FileInfo{"/etc/letsencrypt/options-ssl-apache.conf": {Path: "/etc/letsencrypt/options-ssl-apache.conf", Mode: fs.FileMode(0o644)}}}
		if r := one(t, "WEB-APA-013", f); r.Status != want {
			t.Errorf("%q: want %s, got %s %q %v", conf, want, r.Status, r.Message, r.Evidence)
		}
	}
}

func TestNginxReviewNotes(t *testing.T) {
	const two = "server { listen 443 ssl; server_name a.example.test; } server { listen 443 ssl; server_name b.example.test; }"
	runConfCases(t, "WEB-NGX-018", "http { ", " }", []confCase{
		{two, check.Fail},
		{two + " server { listen 443 ssl default_server; ssl_reject_handshake on; }", check.Pass},
		{"server { listen 443 ssl; }", check.Pass},
		{"server { listen 443 ssl; } server { listen 192.0.2.1:443 ssl; }", check.Pass}, // another address
		{"server { listen 80; } server { listen 80; }", check.Pass},                     // plain HTTP is not judged
		{"server { location /do { valid_referers none server_names; if ($invalid_referer) { return 403; } proxy_pass http://127.0.0.1:1; } }", check.Fail},
		{"server { location ~ \\.png$ { valid_referers none blocked server_names; if ($invalid_referer) { return 403; } } }", check.Pass},
		{"server { location /do { valid_referers server_names; if ($invalid_referer) { return 403; } proxy_pass http://127.0.0.1:1; } }", check.Pass},
		{"resolver 8.8.8.8 valid=30s; server { location / { proxy_pass http://$pool; } }", check.Fail},
		{"resolver [2001:4860:4860::8888]:53; server { location / { proxy_pass http://app.example.test$request_uri; } }", check.Fail},
		{"resolver 127.0.0.53; server { location / { proxy_pass http://$pool; } }", check.Pass},
		{"resolver 192.168.1.1; server { location / { proxy_pass http://$pool; } }", check.Pass},
		{"resolver 8.8.8.8; server { location / { proxy_pass http://127.0.0.1:3000$request_uri; } }", check.Pass}, // no lookup
		{"resolver 8.8.8.8; upstream app { server 127.0.0.1:1; } server { location / { proxy_pass http://app$request_uri; } }", check.Pass},
		{"resolver 8.8.8.8; server { listen 443 ssl; ssl_stapling on; }", check.Pass},
		// A variable that only ever names an upstream group or an address.
		{"resolver 8.8.8.8; upstream app { server 127.0.0.1:1; } server { set $up app; location / { proxy_pass http://$up; } }", check.Pass},
		{"resolver 8.8.8.8; server { set $up http://127.0.0.1:3000; location / { proxy_pass $up$request_uri; } }", check.Pass},
		{"resolver 8.8.8.8; upstream app { server 127.0.0.1:1; } map $host $up { default app; } server { location / { proxy_pass http://$up; } }", check.Pass},
		{"resolver 8.8.8.8; upstream app { server 127.0.0.1:1; } server { set $up app; if ($arg_a) { set $up app.example.test; } location / { proxy_pass http://$up; } }", check.Fail},
		{"resolver 8.8.8.8; server { set $up app; location / { proxy_pass http://$up; } }", check.Fail},
	})
}

func TestGap2ConfigChecksIncomplete(t *testing.T) {
	for _, id := range []string{"WEB-NGX-014", "WEB-NGX-015", "WEB-NGX-016", "WEB-NGX-017", "WEB-NGX-018"} {
		f := ngx("http { server { listen 80; } }")
		f.IncompleteFiles = map[string]bool{"/etc/nginx/nginx.conf": true}
		if r := one(t, id, f); r.Status != check.Incomplete {
			t.Errorf("%s on a truncated configuration: want incomplete, got %+v", id, r)
		}
		if r := one(t, id, &sys.Fake{}); r.Status != check.Skip {
			t.Errorf("%s without nginx: want skip, got %+v", id, r)
		}
	}
	f := &sys.Fake{Files: map[string]string{"/etc/apache2/apache2.conf": "Listen 80\n"}, IncompleteFiles: map[string]bool{"/etc/apache2/apache2.conf": true}}
	if r := one(t, "WEB-APA-013", f); r.Status != check.Incomplete {
		t.Errorf("WEB-APA-013 on a truncated configuration: want incomplete, got %+v", r)
	}
}
