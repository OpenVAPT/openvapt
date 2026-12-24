package collect

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/sys"
)

func targetsOf(conf string) string {
	return targetsIn(&sys.Fake{Files: map[string]string{"/etc/nginx/conf.d/a.conf": conf}})
}

func targetsIn(s sys.System) string {
	var out []string
	for _, t := range WebTargets(s) {
		s := t.Name + " " + t.Scheme + ":" + t.Port
		if t.OffLoopback {
			s += " off"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// Braces, semicolons and # inside quoted text or a variable are not syntax,
// and a statement can span lines.
func TestNginxTextIsReadAsNginxReadsIt(t *testing.T) {
	const tail = " server_name a.test;\n listen 192.0.2.1:80;\n}\n"
	for name, conf := range map[string]string{
		"closing brace in quotes":  "server {\n location = /x { return 200 \"}\"; }\n" + tail,
		"single quotes":            "server {\n location = /x { return 200 '}}'; }\n" + tail,
		"escaped quote":            "server {\n location = /x { return 200 \"\\\"}\"; }\n" + tail,
		"quote over two lines":     "server {\n add_header X \"a;\n } b\";\n" + tail,
		"variable in braces":       "server {\n set $x ${host}; rewrite ^/(a|b)$ /${x}} break;\n" + tail,
		"hash in a pattern":        "server {\n location ~* \\.sql$|^#.*#$|~$ { deny all; }\n" + tail,
		"hash inside a word":       "server {\n rewrite ^/a#}$ /b;\n" + tail,
		"brace in a comment":       "server { # }\n" + tail,
		"apostrophe in a comment":  "server {\n # don't {\n" + tail,
		"apostrophe inside a word": "server {\n return 200 it's;\n" + tail,
		"one line":                 "server { listen 192.0.2.1:80; server_name a.test; }",
		"listen on two lines":      "server {\n listen\n 192.0.2.1:80;\n server_name\n a.test;\n}\n",
		"escaped brace":            "server {\n rewrite ^/a\\}$ /b;\n" + tail,
	} {
		const want = "a.test http:80 off"
		if got := targetsOf(conf); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
	// Apache text is never rewritten.
	const apache = "<VirtualHost *:80>\n ServerName a.test\n # server {\n</VirtualHost>\n"
	if nginxLines(apache) != apache {
		t.Error("Apache text was changed")
	}
	// Broken input ends, and never panics.
	for _, s := range []string{"server {", "server { \"", "server { ${", "server { \\", "server { #", "}}} server { ' ; }"} {
		nginxLines(s)
	}
}

// Two blocks can share a name and port on different addresses. The one that
// is not reachable is listed too, never hidden behind the other.
func TestBlocksOnTwoAddressesAreBothListed(t *testing.T) {
	block := func(l string) string { return "server {\n listen " + l + ";\n server_name a.test;\n}\n" }
	for _, x := range []struct{ conf, want string }{
		{block("127.0.0.1:443 ssl") + block("192.0.2.1:443 ssl"), "a.test https:443, a.test https:443 off"},
		{block("192.0.2.1:80") + block("192.0.2.2:80"), "a.test http:80 off"},
		{block("8080;\n listen 8443 ssl"), "a.test http:8080, a.test https:8443"},
		{block("443 ssl;\n listen 192.0.2.1:80"), "a.test http:80 off, a.test https:443"},
		{block("9443;\n ssl_certificate /a.pem"), "a.test http:9443"},
		{block("9443;\n ssl on"), "a.test https:9443"},
		{block("8443 default_server\n ssl"), "a.test https:8443"},
		{block("443"), "a.test http:443"},
		{block("443") + "server { listen 443 ssl; server_name b.test; }", "a.test https:443, b.test https:443"},
		// A default server without a usable name still decides for its address.
		{"server { listen 443 ssl default_server; server_name _; }\n" + block("443"), "a.test https:443"},
		{"server { listen *:443 ssl; }\n" + block("0.0.0.0:443"), "a.test https:443"},
		{"server { listen 192.0.2.1:443 ssl; server_name b.test; }\n" + block("127.0.0.1:443"), "a.test http:443, b.test https:443 off"},
		{block("443;\n include tls.conf"), "a.test https:443"},
		{block("443;\n location / { include p.conf; }"), "a.test http:443"},
		{"ssl on;\n" + block("8443"), "a.test https:8443"},
		{"server { server_name a.test; }", "a.test http:80"},
		{"server { server_name a.test; ssl_certificate /a.pem; }", "a.test http:80"},
		{"# from <VirtualHost *:80>\nserver { listen 80; server_name a.test; }", "a.test http:80"},
		{"server {\n include l.conf;\n ssl_certificate /a.pem;\n server_name a.test;\n}\n", "a.test https:443"},
	} {
		if got := targetsOf(x.conf); got != x.want {
			t.Errorf("got %q, want %q for\n%s", got, x.want, x.conf)
		}
	}
}

// Apache's <VirtualHost *:80> covers only the addresses Apache listens on.
// When separate sockets hold the port, another program may own 127.0.0.1.
func TestSeparateSocketsMakeAWildcardUncertain(t *testing.T) {
	const lo, lan, all = "0100007F", "0A02000A", "00000000"
	for _, x := range []struct {
		name, tcp, tcp6 string
		off             bool
	}{
		{"loopback and another address", lo + " " + lan, "", true},
		{"loopback and IPv6", lo, strings.Repeat("0", 32), true},
		{"every address", all, "", false},
		{"every address and loopback", all + " " + lo, "", false},
		{"only another address", lan, "", false},
		{"only loopback", lo, "", false},
		{"nothing known", "", "", false},
	} {
		table := func(ips string) string {
			s := "head\n"
			for i, ip := range strings.Fields(ips) {
				s += fmt.Sprintf(" %d: %s:0050 0:0 0A\n", i, ip)
			}
			return s
		}
		f := &sys.Fake{Files: map[string]string{
			"/etc/apache2/sites-enabled/a": "<VirtualHost *:80>\n ServerName a.test\n</VirtualHost>\n",
			"/proc/net/tcp":                table(x.tcp), "/proc/net/tcp6": table(x.tcp6), "/proc/net/udp": "head\n",
		}}
		if got := OffLoopback(f, "a.test", "80"); got != x.off {
			t.Errorf("%s: off loopback = %v, want %v", x.name, got, x.off)
		}
	}
}

// cutSystem stops every file search early.
type cutSystem struct{ *sys.Fake }

func (c *cutSystem) Glob(p string) ([]string, error) {
	m, _ := c.Fake.Glob(p)
	return m, sys.ErrTooMany
}

// What was left out is said, never dropped.
func TestWebAndProjectGaps(t *testing.T) {
	const conf = "/etc/nginx/conf.d/a.conf"
	f := &sys.Fake{Files: map[string]string{conf: "server { server_name a.test; }"}, IncompleteFiles: map[string]bool{conf: true}}
	if g := WebGaps(f); len(g) != 1 || !strings.Contains(g[0], conf) {
		t.Errorf("truncated file: %v", g)
	}
	var b strings.Builder
	for i := range maxTargets + 7 {
		fmt.Fprintf(&b, "server { listen 80; server_name s%d.test; root /srv/r%d; }\n", i, i)
	}
	f = &sys.Fake{Files: map[string]string{conf: b.String()}}
	if g := WebGaps(f); len(g) != 1 || !strings.HasPrefix(g[0], "7 of the 107 ") || len(WebTargets(f)) != maxTargets {
		t.Errorf("too many sites: %v", g)
	}
	b.Reset()
	for i := range maxTargets + 5 {
		fmt.Fprintf(&b, "server { listen 443 ssl; server_name s%d.test; }\n", i)
	}
	if n := len(TLSNames(&sys.Fake{Files: map[string]string{conf: b.String()}})); n != maxTargets {
		t.Errorf("%d names would be tried over TLS", n)
	}
	// The limit never keeps only the plain half of a site.
	b.Reset()
	for i := range maxTargets - 1 {
		fmt.Fprintf(&b, "server { listen 80; server_name a%03d.test; }\n", i)
	}
	b.WriteString("server { listen 80; listen 443 ssl; server_name b.test; }\n")
	f = &sys.Fake{Files: map[string]string{conf: b.String()}}
	if g := WebGaps(f); len(g) != 1 || !strings.HasPrefix(g[0], "2 of the 101 ") || len(TLSNames(f)) != 0 {
		t.Errorf("split site: %v, tried over TLS: %v", g, TLSNames(f))
	}
	f = &sys.Fake{Files: map[string]string{conf: "x"}, IncompleteFiles: map[string]bool{conf: true}}
	if _, gap := ProjectFiles(context.Background(), f, "yarn.lock"); !strings.Contains(gap, conf) {
		t.Errorf("an unread web configuration is not said: %q", gap)
	}
	f = &sys.Fake{Files: map[string]string{conf: "include /etc/nginx/i/0;"}}
	for i := range 20 {
		f.Files[fmt.Sprintf("/etc/nginx/i/%d", i)] = fmt.Sprintf("include /etc/nginx/i/%d;", i+1)
	}
	if g := WebGaps(f); len(g) != 1 || !strings.Contains(g[0], "more than 16") {
		t.Errorf("deep includes: %v", g)
	}
	if g := WebGaps(&cutSystem{Fake: &sys.Fake{Files: map[string]string{conf: ""}}}); len(g) != len(vhostPatterns) {
		t.Errorf("cut search: %v", g)
	}
	ctx := context.Background()
	f = &sys.Fake{Files: map[string]string{}}
	for i := range maxProjectFiles {
		f.Files[fmt.Sprintf("/srv/p%03d/.env", i)] = ""
	}
	if p, gap := ProjectFiles(ctx, f, ".env"); len(p) != maxProjectFiles || gap != "" {
		t.Errorf("at the limit: %d files, gap %q", len(p), gap)
	}
	f.Files["/srv/zz/.env"] = ""
	if p, gap := ProjectFiles(ctx, f, ".env"); len(p) != maxProjectFiles || gap == "" {
		t.Errorf("over the limit: %d files, gap %q", len(p), gap)
	}
	b.Reset()
	for i := range maxDocRoots + 1 {
		fmt.Fprintf(&b, "root /srv/r%02d;\n", i)
	}
	f = &sys.Fake{Files: map[string]string{conf: b.String()}}
	if DocRootGap(ctx, f) == "" || len(DocRoots(ctx, f)) != maxDocRoots {
		t.Error("document roots over the limit were dropped silently")
	}
}

// A site in an included file has its document root checked like any other.
func TestDocRootsFollowIncludes(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{
		"/etc/nginx/nginx.conf":      "http { include /etc/nginx/vhosts/*.conf; }",
		"/etc/nginx/vhosts/a.conf":   "server { server_name a.test; root /data/a; }",
		"/etc/nginx/conf.d/cut.conf": "server { root /data/cut; ",
	}, IncompleteFiles: map[string]bool{"/etc/nginx/conf.d/cut.conf": true}}
	if got := DocRoots(context.Background(), f); !slices.Equal(got, []string{"/data/a", "/data/cut"}) {
		t.Errorf("got %v", got)
	}
}

// A relative include starts at the server's own folder, and an include that
// may hold a website and is not read is said.
func TestIncludesThatAreFollowedAndNot(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{
		"/etc/nginx/nginx.conf": "include /usr/share/nginx/modules/*.conf;\nhttp { include mime.types; include vhosts.d/*.conf; include /home/u/sites/*.conf; include ../secret; }\n" +
			"server { server_name in.test; include /etc/letsencrypt/options-ssl-nginx.conf; include /home/u/extra; }",
		"/etc/nginx/mime.types":           "types { text/html html; }",
		"/etc/nginx/vhosts.d/shop.conf":   "server { listen 80; server_name shop.test; root /data/shop; }",
		"/etc/httpd/conf/httpd.conf":      "IncludeOptional vh/*.conf\n",
		"/etc/httpd/vh/a.conf":            "<VirtualHost *:80>\nServerName a.test\nDocumentRoot \"/data/a\"\n</VirtualHost>\n",
		"/etc/secret":                     "server { server_name secret.test; }",
		"/home/u/sites/hidden.conf":       "server { server_name hidden.test; }",
		"/usr/share/nginx/modules/a.conf": "load_module a.so;",
	}}
	var got []string
	for _, w := range WebTargets(f) {
		got = append(got, w.Name)
	}
	if !slices.Equal(got, []string{"a.test", "in.test", "shop.test"}) {
		t.Errorf("sites %v", got)
	}
	if r := DocRoots(context.Background(), f); !slices.Equal(r, []string{"/data/a", "/data/shop"}) {
		t.Errorf("roots %v", r)
	}
	g := WebGaps(f)
	if len(g) != 3 || !strings.Contains(g[0], "/home/u/extra in a website") || !strings.Contains(g[1], "/home/u/sites/*.conf") || !strings.Contains(g[2], " /etc/secret,") {
		t.Errorf("gaps %q", g)
	}
	if _, ok := WebInventory(context.Background(), f); ok {
		t.Error("the inventory is called complete although a site file was not read")
	}
}

// Apache answers from the block that names the port when another has a bare *.
func TestApacheNamedPortWins(t *testing.T) {
	for _, all := range []string{"*", "_default_", "[::]"} {
		f := &sys.Fake{Files: map[string]string{"/etc/apache2/sites-enabled/a": "<VirtualHost *>\nServerName bare.test\n</VirtualHost>\n<VirtualHost " + all + ":80>\nServerName port.test\n</VirtualHost>\n"}}
		if !OffLoopback(f, "bare.test", "80") || OffLoopback(f, "bare.test", "443") || OffLoopback(f, "port.test", "80") {
			t.Errorf("%s: targets %+v", all, WebTargets(f))
		}
	}
}

// Sites outside sites-enabled are found from Apache's main file, and the name
// of the main server is used only where Apache uses it.
func TestApacheMainFile(t *testing.T) {
	const deb, suse, rhel = "/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf", "/etc/httpd/conf/httpd.conf"
	vh := func(addr, more string) string { return "<VirtualHost " + addr + ">\n" + more + "\n</VirtualHost>\n" }
	for _, x := range []struct {
		name  string
		files map[string]string
		want  string
		gaps  int
	}{
		{"openSUSE", map[string]string{suse: "IncludeOptional /etc/apache2/vhosts.d/*.conf\n", "/etc/apache2/vhosts.d/a.conf": vh("*:443", "ServerName a.test\nSSLEngine on")}, "a.test https:443", 0},
		{"Debian, relative", map[string]string{deb: "Include ports.conf\nIncludeOptional own/*.conf\n", "/etc/apache2/ports.conf": "Listen 80\n<IfModule ssl_module>\n\tListen 443\n</IfModule>\n", "/etc/apache2/own/a.conf": vh("*:80", "ServerName a.test")}, "a.test http:80", 0},
		{"a general name that no block leaves room for", map[string]string{deb: "ServerName host.test\nListen 80\nListen 443\n", "/etc/apache2/sites-enabled/a": vh("*:80", "ServerName a.test")}, "a.test http:80", 0},
		{"a general name for a block without one", map[string]string{deb: "ServerName host.test\n", "/etc/apache2/sites-enabled/000": vh("*:80", "DocumentRoot /var/www/html")}, "host.test http:80", 0},
		{"an address is no name", map[string]string{deb: "ServerName 127.0.0.1\n", "/etc/apache2/sites-enabled/000": vh("*:80", "DocumentRoot /var/www/html")}, "", 0},
		{"Red Hat with mod_ssl", map[string]string{rhel: "ServerName www.test:80\nListen 80\nIncludeOptional conf.d/*.conf\n", "/etc/httpd/conf.d/ssl.conf": "Listen 443 https\n" + vh("_default_:443", "SSLEngine on")}, "www.test http:80, www.test https:443", 0},
		{"main server on its own port", map[string]string{rhel: "ServerName www.test\nListen 127.0.0.1:8080\nListen 8443 https\n"}, "www.test http:8080", 0},
		{"a block whose name is no website", map[string]string{deb: "ServerName host.test\n", "/etc/apache2/sites-enabled/a": vh("*:80", "ServerName a.test") + vh("*:80", "ServerName intranet")}, "a.test http:80", 0},
		{"main server with TLS", map[string]string{rhel: "ServerName www.test\nListen 443\nSSLEngine on\n"}, "www.test https:443", 0},
		{"only a TLS port", map[string]string{rhel: "ServerName www.test\nListen 443 https\n"}, "", 0},
		{"no Listen line seen", map[string]string{rhel: "ServerName www.test\n"}, "www.test http:80", 0},
		{"main server hidden by an exact address", map[string]string{rhel: "ServerName www.test\nListen 80\n" + vh("127.0.0.1:80", "ServerName a.test")}, "a.test http:80", 0},
		{"variable", map[string]string{deb: "IncludeOptional ${SITES}/*.conf\n"}, "", 1},
		{"ModSecurity", map[string]string{deb: "IncludeOptional mods-enabled/*.conf\n", "/etc/apache2/mods-enabled/security2.conf": "<IfModule security2_module>\nIncludeOptional /etc/modsecurity/*.conf\nIncludeOptional /usr/share/modsecurity-crs/*.load\n</IfModule>\n"}, "", 0},
	} {
		f := &sys.Fake{Files: x.files}
		var got []string
		for _, w := range WebTargets(f) {
			s := w.Name + " " + w.Scheme + ":" + w.Port
			if w.OffLoopback {
				s += " off"
			}
			got = append(got, s)
		}
		if s := strings.Join(got, ", "); s != x.want || len(WebGaps(f)) != x.gaps {
			t.Errorf("%s: got %q, gaps %q; want %q", x.name, s, WebGaps(f), x.want)
		}
	}
}

// What a file included inside a block says belongs to that block, never to
// the main server or to a site of its own.
func TestIncludeInsideABlock(t *testing.T) {
	const deb, rhel, ngx = "/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/etc/nginx/nginx.conf"
	vh := func(addr, more string) string { return "<VirtualHost " + addr + ">\n" + more + "\n</VirtualHost>\n" }
	for _, x := range []struct {
		name  string
		files map[string]string
		want  string
		gaps  int
	}{
		{"TLS lines", map[string]string{rhel: "ServerName www.test\nListen 80\n" + vh("*:443", "Include tls.inc"), "/etc/httpd/tls.inc": "SSLEngine on\n"}, "www.test http:80, www.test https:443", 0},
		{"TLS lines on another port", map[string]string{rhel: "ServerName www.test\nListen 80\n" + vh("*:8443", "ServerName a.test\nInclude tls.inc"), "/etc/httpd/tls.inc": "\tSSLEngine \"on\" # all sites\n"}, "a.test https:8443, www.test http:80", 0},
		{"two files deep", map[string]string{rhel: "ServerName www.test\nListen 80\n" + vh("*:8443", "ServerName a.test\nInclude one.inc"), "/etc/httpd/one.inc": "Include two.inc\n", "/etc/httpd/two.inc": "SSLEngine on\n"}, "a.test https:8443, www.test http:80", 0},
		{"the last of repeated lines in an included file counts", map[string]string{rhel: "ServerName www.test\nListen 80\n" + vh("*:8443", "ServerName a.test\nInclude tls.inc"), "/etc/httpd/tls.inc": "SSLEngine on\nSSLEngine off\nSSLEngine on\n"}, "a.test https:8443, www.test http:80", 0},
		{"the last SSLEngine line counts", map[string]string{rhel: "ServerName www.test\nListen 80\n" + vh("*:8080", "ServerName a.test\nInclude tls.inc\nSSLEngine off"), "/etc/httpd/tls.inc": "SSLEngine on\n"}, "a.test http:8080, www.test http:80", 0},
		{"names", map[string]string{deb: "Listen 80\nListen 81\n" + vh("*:80", "Include name.inc"), "/etc/apache2/name.inc": "ServerName a.test\nServerAlias b.test\nDocumentRoot /data/a\n"}, "a.test http:80, b.test http:80", 0},
		{"inside and outside, block first", map[string]string{rhel: "ServerName www.test\nListen 8080\n" + vh("*:8443", "ServerName a.test\nInclude tls.inc") + "Include tls.inc\n", "/etc/httpd/tls.inc": "SSLEngine on\n"}, "a.test https:8443, www.test https:8080", 0},
		{"inside and outside, block last", map[string]string{rhel: "ServerName www.test\nListen 8080\nInclude tls.inc\n" + vh("*:8443", "ServerName a.test\nInclude tls.inc"), "/etc/httpd/tls.inc": "SSLEngine on\n"}, "a.test https:8443, www.test https:8080", 0},
		{"found by its folder first", map[string]string{deb: "ServerName www.test\nListen 80\nIncludeOptional sites-enabled/*.conf\n", "/etc/apache2/sites-enabled/a.conf": vh("*:8443", "Include sites-enabled/a.inc"), "/etc/apache2/sites-enabled/a.inc": "ServerName a.test\nInclude tls.inc\n", "/etc/apache2/tls.inc": "SSLEngine on\n"}, "a.test https:8443, www.test http:80", 0},
		{"found by its folder and included outside", map[string]string{rhel: "ServerName www.test\nListen 8080\nIncludeOptional conf.d/*.conf\n", "/etc/httpd/conf.d/a.conf": vh("*:8443", "ServerName a.test\nInclude conf.d/tls.conf"), "/etc/httpd/conf.d/tls.conf": "SSLEngine on\n"}, "a.test https:8443, www.test https:8080", 0},
		{"a loop ends", map[string]string{deb: vh("*:80", "ServerName a.test\nInclude l.inc"), "/etc/apache2/l.inc": "Include l.inc\nServerAlias b.test\n"}, "a.test http:80, b.test http:80", 0},
		{"nginx, one shared file", map[string]string{ngx: "http {\nserver { include tls.inc; server_name a.test; }\nserver { listen 80; server_name b.test; }\nserver { include tls.inc; server_name c.test; }\n}", "/etc/nginx/tls.inc": "listen 192.0.2.1:8443 ssl; ssl_certificate /a.pem;\n"}, "a.test https:8443 off, b.test http:80, c.test https:8443 off", 0},
		{"nginx, old ssl on", map[string]string{ngx: "server { listen 8443; server_name a.test; include on.inc; }\nserver { listen 81; server_name b.test; }", "/etc/nginx/on.inc": "ssl on;\n"}, "a.test https:8443, b.test http:81", 0},
		{"nginx, names found by their folder first", map[string]string{"/etc/nginx/conf.d/z.conf": "server { listen 81; include conf.d/names.conf; }", "/etc/nginx/conf.d/names.conf": "server_name\n a.test b.test;\nlocation / { return 200 'listen 82;'; }"}, "a.test http:81, b.test http:81", 0},
		{"nginx, a file that says nothing about TLS", map[string]string{ngx: "server { listen 443; server_name a.test; include php.inc; }", "/etc/nginx/php.inc": "location / { include other.inc; }"}, "a.test http:443", 0},
		{"nginx, a file two deep that is not read", map[string]string{ngx: "server { listen 443; server_name a.test; include x.inc; }", "/etc/nginx/x.inc": "include /srv/tls.conf;"}, "a.test https:443", 1},
	} {
		f := &sys.Fake{Files: x.files}
		if got := targetsIn(f); got != x.want || len(WebGaps(f)) != x.gaps {
			t.Errorf("%s: got %q, gaps %q; want %q", x.name, got, WebGaps(f), x.want)
		}
	}
	// The document roots of such a file still count, and a file that cannot
	// be read completely is said once, however many blocks include it.
	f := &sys.Fake{Files: map[string]string{
		deb:                    vh("*:80", "ServerName a.test\nInclude r.inc\nInclude cut.inc") + vh("*:81", "ServerName b.test\nInclude cut.inc") + "Include cut.inc\n",
		"/etc/apache2/r.inc":   "DocumentRoot /data/a\n",
		"/etc/apache2/cut.inc": "SSLEngine on\n",
	}, IncompleteFiles: map[string]bool{"/etc/apache2/cut.inc": true}}
	if got := DocRoots(context.Background(), f); !slices.Equal(got, []string{"/data/a"}) {
		t.Errorf("roots %v", got)
	}
	if g := WebGaps(f); len(g) != 1 || !strings.Contains(g[0], "cut.inc could not be read completely") {
		t.Errorf("gaps %q", g)
	}
	// Port 443 stays TLS when the file that may switch it on is incomplete.
	f = &sys.Fake{Files: map[string]string{
		ngx:                  "server { listen 443; server_name a.test; include cut.inc; }",
		"/etc/nginx/cut.inc": "root /data/a;\n",
	}, IncompleteFiles: map[string]bool{"/etc/nginx/cut.inc": true}}
	if got := targetsIn(f); got != "a.test https:443" || len(WebGaps(f)) != 1 {
		t.Errorf("incomplete include: got %q, gaps %q", got, WebGaps(f))
	}
}

func TestTLSNamesLeavesOutPlainSites(t *testing.T) {
	f := &sys.Fake{Files: map[string]string{
		"/etc/nginx/conf.d/a.conf":                  "server { listen 80; server_name plain.test; }\nserver { listen 443 ssl; server_name tls.test; }\nserver { listen 8443 ssl; server_name other.test; }\n",
		"/usr/local/lsws/conf/vhosts/a/vhconf.conf": "vhDomain lite.test\n",
	}}
	if got := TLSNames(f); !slices.Equal(got, []string{"lite.test", "tls.test"}) {
		t.Errorf("got %v", got)
	}
}
