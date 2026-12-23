package lab

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// Fixtures for WEB-NGX-014 to WEB-NGX-018, WEB-APA-013, WEB-TLS-002,
// WEB-SEC-002 and WEB-SEC-003, and for what WEB-APA-012, WEB-PHP-001,
// WEB-DOC-001, WEB-DOC-003, WEB-HDR-005, WEB-HDR-007 and NET-TLS-004 look at
// since the same change.

func init() { Register(webGap2Vulnerable, webGap2Hardened) }

// setHomeBody puts elements into the home page of the lab site.
func setHomeBody(f *sys.Fake, add string) {
	home := f.HTTPResp["https://"+site+"/"]
	home.Body = strings.Replace(home.Body, "<html>", "<html>"+add, 1)
	f.HTTPResp["https://"+site+"/"] = home
}

func webGap2Vulnerable(f *sys.Fake) {
	// No server_name, so the block adds no website to the probe list.
	f.Files["/etc/nginx/conf.d/gap2.conf"] = `error_log off;
server {
    listen 8443 ssl;
    ssl_certificate /etc/ssl/certs/shop.pem;
    access_log off;
    resolver 1.1.1.1;
    location /admin/ { allow 192.0.2.0/24; proxy_pass http://127.0.0.1:3001; proxy_set_header Host $http_host; }
    location /internal { allow 192.0.2.0/24; deny all; return 200 "internal"; }
    location ~ ^/user/([^/]+)$ { return 302 /profile/$1; }
    location /preview { proxy_pass http://$arg_host/; }
}
server {
    listen 8443 ssl;
    ssl_certificate /etc/ssl/certs/shop.pem;
}
`
	setHomeBody(f, `<script src="http://`+site+`/js/menu.js"></script>`+
		`<script src="https://static.example.org/ajax/libs/slider/3.7.1/slider.min.js"></script>`+
		`<script src="https://polyfill.io/v3/polyfill.min.js"></script>`+
		`<form action="http://`+site+`/newsletter" method="post"></form>`+
		"<br />\n<b>Warning</b>:  Undefined variable $menu in <b>/var/www/shop/index.php</b> on line <b>12</b><br />\n")
	setHome(f, "Referrer-Policy", "no-referrer-when-downgrade", "X-Debug-Token", "4f1c2a", "X-Backend-Server", "10.0.0.12")
	for _, name := range []string{".git-credentials", "terraform.tfstate", "auth.json", "installer.php"} {
		f.Infos["/var/www/shop/"+name] = sys.FileInfo{Path: "/var/www/shop/" + name, Mode: 0o640}
	}
	// A modern cipher with RSA key exchange, which has no forward secrecy.
	suite := tls.TLS_RSA_WITH_AES_128_GCM_SHA256
	f.TLSCipherResp["443/"+site+"/"+fmt.Sprint(suite)] = sys.TLSInfo{Version: tls.VersionTLS12, Cipher: suite}
}

func webGap2Hardened(f *sys.Fake) {
	f.Files["/etc/nginx/conf.d/gap2.conf"] = `error_log /var/log/nginx/error.log warn;
access_log /var/log/nginx/access.log;
server {
    listen 443 ssl default_server;
    ssl_reject_handshake on;
}
server {
    listen 8443 ssl;
    ssl_certificate /etc/ssl/certs/shop.pem;
    resolver 127.0.0.53;
    location /admin/ { allow 192.0.2.0/24; deny all; proxy_pass http://127.0.0.1:3001; proxy_set_header Host $host; }
    location ~ "^/user/([A-Za-z0-9_-]+)$" { return 302 /profile/$1; }
    location /files/ { proxy_pass http://127.0.0.1:3002$request_uri; }
    location = /favicon.ico { access_log off; return 204; }
}
`
	f.Files["/etc/apache2/conf-enabled/other-vhosts-access-log.conf"] = "CustomLog ${APACHE_LOG_DIR}/other_vhosts_access.log vhost_combined\n"
	setHomeBody(f, `<script src="/js/menu.js"></script>`+
		`<script src="https://static.example.org/ajax/libs/slider/3.7.1/slider.min.js" integrity="sha384-ZXhhbXBsZQ==" crossorigin="anonymous"></script>`+
		`<form action="/newsletter" method="post"></form>`)
	// WEB-PHP-001 looks at the answer for a path that cannot exist.
	f.HTTPResp["https://"+site+"/openvapt-probe-404-x7q"] = sys.HTTPResponse{Status: 404, Header: http.Header{"Content-Type": {"text/html"}}, Body: "<html><h1>Page Not Found</h1></html>"}
}
