package lab

import (
	"net/http"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// Fixtures for the web checks added or reworked in the 2026-12 review:
// nginx block-tree rules (WEB-NGX-008 to WEB-NGX-013), the open proxy and
// request parsing rules, PHP-FPM pools, the newer exposure probes, the
// header consistency checks, the CORS skip rule and the Tomcat AJP default.

// phpSessionKeyReview is the php -r command WEB-PHP-005 runs since it also
// reads session.cookie_secure.
func phpSessionKeyReview() string {
	var b strings.Builder
	for _, k := range []string{"session.cookie_httponly", "session.use_strict_mode", "session.cookie_samesite", "session.cookie_secure"} {
		b.WriteString("echo ini_get('" + k + "'),\"\\n\";")
	}
	return "php -r " + b.String()
}

// setHome replaces headers on the home page of the lab site without
// touching the header map other fixtures may share.
func setHome(f *sys.Fake, kv ...string) {
	home := f.HTTPResp["https://"+site+"/"]
	h := home.Header.Clone()
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	home.Header = h
	f.HTTPResp["https://"+site+"/"] = home
}

func init() { Register(webReviewVulnerable, webReviewHardened) }

func webReviewVulnerable(f *sys.Fake) {
	// A second nginx server block with the classic mistakes: alias without a
	// trailing slash, $uri in a redirect, a client-chosen proxy target,
	// early data with no Early-Data header, a location whose add_header
	// drops the inherited security headers, and no dot-file rule.
	f.Files["/etc/nginx/conf.d/review.conf"] = `merge_slashes off;
underscores_in_headers on;
ignore_invalid_headers off;
resolver 127.0.0.53;
server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/certs/shop.pem;
    ssl_early_data on;
    root /var/www/shop;
    add_header X-Frame-Options SAMEORIGIN always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    location /assets { alias /var/www/shop/static/; }
    location /go { return 302 https://www.example.test$uri; }
    location /api/ { proxy_pass http://127.0.0.1:3000; add_header Cache-Control no-store; }
    location /fetch/ { proxy_pass http://$http_host$request_uri; }
    location ~ \.php$ { fastcgi_pass 127.0.0.1:9000; }
}
`
	f.Files["/etc/apache2/conf-enabled/review.conf"] = "HttpProtocolOptions Unsafe\nProxyRequests On\n<Proxy \"*\">\n    Require all granted\n</Proxy>\n"
	f.Files["/etc/haproxy/haproxy.cfg"] = "defaults\n    mode http\nfrontend web\n    bind :8081\n    option accept-invalid-http-request\n    default_backend app\n"

	// PHP-FPM on every address with no client list and no extension limit.
	f.Files["/etc/php/7.2/fpm/pool.d/www.conf"] = "[www]\nuser = www-data\nlisten = 0.0.0.0:9000\n;listen.allowed_clients = 127.0.0.1\nsecurity.limit_extensions =\n"
	f.Files["/etc/php/7.2/fpm/php.ini"] = "[PHP]\ncgi.fix_pathinfo=1\n"
	f.Commands[phpSessionKeyReview()] = "\n0\n\n\n"

	// Tomcat 9.0.30: an AJP connector with no address listens everywhere.
	f.Files["/usr/share/tomcat9/RELEASE-NOTES"] = "                     Apache Tomcat Version 9.0.30\n                            Release Notes\n"

	setHome(f, "Strict-Transport-Security", "max-age=300; preload", "X-XSS-Protection", "1; mode=block", "Expect-CT", "max-age=86400, enforce")

	text := func(ct, body string) sys.HTTPResponse {
		return sys.HTTPResponse{Status: 200, Header: http.Header{"Content-Type": {ct}}, Body: body}
	}
	f.HTTPResp["https://"+site+"/metrics"] = text("text/plain; version=0.0.4", "# HELP http_requests_total Total requests.\n# TYPE http_requests_total counter\nhttp_requests_total{path=\"/admin\"} 12\n")
	f.HTTPResp["https://"+site+"/debug/pprof/"] = text("text/html; charset=utf-8", "<html>\n<head>\n<title>/debug/pprof/</title>\n</head>\n<body>\n/debug/pprof/\n<br>\n<p>Set debug=1 as a query parameter to export in legacy text format</p>\n<br>\nTypes of profiles available:\n</body>\n</html>\n")
	f.HTTPResp["https://"+site+"/actuator/heapdump"] = text("application/octet-stream", "JAVA PROFILE 1.0.2\x00")
	f.HTTPResp["https://"+site+"/.DS_Store"] = text("application/octet-stream", "\x00\x00\x00\x01Bud1\x00\x00\x10\x00")
	f.HTTPResp["https://"+site+"/.htpasswd"] = text("text/plain", "admin:$apr1$examples$notarealhashvalue000000\n")
}

func webReviewHardened(f *sys.Fake) {
	// The same second server block done right.
	f.Files["/etc/nginx/conf.d/review.conf"] = `server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/certs/shop.pem;
    ssl_early_data on;
    root /var/www/shop;
    add_header X-Frame-Options SAMEORIGIN always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    location /assets/ { alias /var/www/shop/static/; }
    location /go { return 302 https://www.example.test$request_uri; }
    location /api/ { proxy_pass http://127.0.0.1:3000; proxy_set_header Host $host; proxy_set_header Early-Data $ssl_early_data; }
    location ~ \.php$ { try_files $uri =404; fastcgi_pass unix:/run/php/php8.3-fpm.sock; fastcgi_param HTTP_EARLY_DATA $ssl_early_data; }
    location ~ /\. { deny all; }
}
`
	f.Files["/etc/apache2/conf-enabled/review.conf"] = "HttpProtocolOptions Strict\nProxyRequests Off\n"
	f.Files["/etc/haproxy/haproxy.cfg"] = "defaults\n    mode http\nfrontend web\n    bind 127.0.0.1:8081\n    default_backend app\n"

	f.Files["/etc/php/8.3/fpm/pool.d/www.conf"] = "[www]\nuser = www-data\nlisten = /run/php/php8.3-fpm.sock\nlisten.owner = www-data\nlisten.mode = 0660\nsecurity.limit_extensions = .php\n"
	f.Files["/etc/php/8.3/fpm/php.ini"] = "[PHP]\ncgi.fix_pathinfo=0\n"
	f.Commands[phpSessionKeyReview()] = "1\n1\nLax\n1\n"

	// One fixed allowed origin, so WEB-COR-001 has a static policy to judge.
	setHome(f, "Cross-Origin-Opener-Policy", "same-origin", "Cross-Origin-Resource-Policy", "same-origin",
		"Access-Control-Allow-Origin", "https://www."+site, "Vary", "Origin")
}
