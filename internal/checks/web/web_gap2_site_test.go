package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

const phpHTML = "<br />\n<b>Warning</b>:  Undefined variable $x in <b>/var/www/shop/index.php</b> on line <b>12</b><br />\n"

func TestPHPErrorPattern(t *testing.T) {
	for body, want := range map[string]string{
		phpHTML: "Warning",
		"<br />\n<b>Fatal error</b>:  Uncaught Error: Call to undefined function a() in /srv/a.php:3\nStack trace:\n#0 {main}\n  thrown in <b>/srv/a.php</b> on line <b>3</b><br />": "Fatal error",
		"Parse error: syntax error, unexpected end of file in /srv/a.php on line 9":                                                                                                  "Parse error",
		"\nPHP Notice: Undefined index: q in C:\\sites\\a.php on line 4\n":                                                                                                           "Notice",
		"<b>Warning</b>: this product is hot. Built in /opt/works on line 5 of the plant":                                                                                            "",
		"Warning: Undefined variable in index.php on line 12":                                                                                                                        "", // no absolute path
		"Warning: cannot open /var/www/a.php":                                                                                                                                        "", // no line number
		"<pre>\n" + phpHTML + "</pre>":                                                                                                                                               "",
		"<p>Example</p><pre><code>\nWarning: x in /srv/a.php on line 2\n</code></pre>":                                                                                               "",
		"<!--\nWarning: x in /srv/a.php on line 2\n-->":                                                                                                                              "",
		"<p>How to fix Warning: x in /srv/a.php on line 2</p>":                                                                                                                       "", // prose, not at the start of a line
		"<pre>shell</pre>\nWarning: x in /srv/a.php on line 2":                                                                                                                       "Warning",
		"&lt;b&gt;Warning&lt;/b&gt;: x in &lt;b&gt;/srv/a.php&lt;/b&gt; on line &lt;b&gt;2&lt;/b&gt;":                                                                                "",
		// Older and rarer kinds, and Xdebug (formats from php-src main.c and Xdebug stack.c).
		"<br />\n<b>Recoverable fatal error</b>:  Object of class A could not be converted in <b>/srv/a.php</b> on line <b>3</b><br />":                                                              "Recoverable fatal error",
		"<br />\n<b>Catchable fatal error</b>:  Argument 1 passed to a() in <b>/srv/a.php</b> on line <b>3</b><br />":                                                                                "Catchable fatal error",
		"<table class='xdebug-error xe-warning' dir='ltr'>\n<tr><th align='left'><span style='color: #fce94f;'>( ! )</span> Warning: Undefined variable $x in /srv/a.php on line <i>3</i></th></tr>": "Warning",
		"<tr><th><span>( ! )</span> Strict standards: x in <a style='color: black' href='editor://open/?file=/srv/a.php&line=3'>/srv/a.php</a> on line <i>3</i></th></tr>":                           "Strict standards",
		"<tr><th><span>( ! )</span> Warning: read the manual</th></tr>":                                                                                                                              "",
		"<br />\n<b>Fatal error</b>:  Uncaught Error: x" + strings.Repeat("\n#1 /srv/b.php(7): b()", 300) + "\n  thrown in <b>/srv/a.php</b> on line <b>3</b><br />":                                 "Fatal error",
		"<b>Warning</b>: hot" + strings.Repeat(" ", maxPHPMessage) + " in <b>/srv/a.php</b> on line <b>3</b>":                                                                                        "",
	} {
		if got := phpError(body); got != want {
			t.Errorf("%q: want %q, got %q", body, want, got)
		}
	}
	phpError(strings.Repeat("\nWarning: a in /", maxPageBody/16)) // bounded
}

func TestPHPErrorsOnPages(t *testing.T) {
	run := func(home, missing string) []check.Result {
		f := homePage(home)
		if missing != "" {
			r := html(missing)
			r.Status = 404
			f.HTTPResp["https://"+shop+baselinePath] = r
		}
		return check.Get("WEB-PHP-001").Run(context.Background(), f)
	}
	for _, tc := range []struct {
		home, missing string
		want          check.Status
	}{
		{"<html>" + phpHTML, "", check.Fail},
		{"<html>ok", "<html>" + phpHTML, check.Fail},
		{"<html>ok", "<html>not found", check.Pass},
		{"<html>ok", "", check.Incomplete}, // the missing page did not answer
	} {
		rs := run(tc.home, tc.missing)
		if len(rs) != 2 || rs[0].Status != check.Skip || rs[1].Status != tc.want {
			t.Errorf("want skip for the binary and %s for the site, got %+v", tc.want, rs)
			continue
		}
		if s := strings.Join(rs[1].Evidence, " "); strings.Contains(s, "/var/www") || strings.Contains(s, "$x") {
			t.Errorf("the evidence repeats the message: %s", s)
		}
	}
	for _, path := range []string{"/", baselinePath} {
		f := homePage("<html>ok")
		f.HTTPResp["https://"+shop+baselinePath] = html("<html>not found")
		r := f.HTTPResp["https://"+shop+path]
		r.Truncated = true
		f.HTTPResp["https://"+shop+path] = r
		if rs := check.Get("WEB-PHP-001").Run(context.Background(), f); rs[1].Status != check.Incomplete {
			t.Errorf("%s was cut: want incomplete, got %+v", path, rs)
		}
	}
	if rs := check.Get("WEB-PHP-001").Run(context.Background(), &sys.Fake{}); len(rs) != 1 || rs[0].Status != check.Skip {
		t.Errorf("no PHP and no site: want one skip, got %+v", rs)
	}
}

func TestDocRootNames(t *testing.T) {
	high := []string{".netrc", ".git-credentials", ".pypirc", "terraform.tfstate", "terraform.tfstate.backup", "sftp.json", "wp-config.php_old", "wp-config.php-2024", "wp-config-backup.txt", "wp-config.txt", "wp-config.php.save"}
	plain := []string{"wp-config.php", "wp-config-sample.php", "netrc", "main.tf", "terraform.tfvars.example", "sftp.js", "index.php"}
	for _, n := range high {
		if _, ok := sensitive(n); !ok {
			t.Errorf("%s must be rated by WEB-DOC-001", n)
		}
	}
	for _, n := range plain {
		if _, ok := sensitive(n); ok {
			t.Errorf("%s is not a secret", n)
		}
		if _, ok := reviewTop(n); ok {
			t.Errorf("%s is not a review item", n)
		}
	}
	if _, ok := review(".npmrc"); !ok {
		t.Error(".npmrc is a review item at any depth")
	}
	for _, n := range []string{"auth.json", "credentials.json", "installer.php", "installer-backup.php", "20260101_shop_installer-backup.php"} {
		if _, ok := reviewTop(n); !ok {
			t.Errorf("%s in the top folder is a review item", n)
		}
		if _, ok := review(n); ok {
			t.Errorf("%s deeper in a site is an ordinary name", n)
		}
	}
}

func TestDocRootReviewTopFolderOnly(t *testing.T) {
	const root = "/var/www/shop"
	conf := "<VirtualHost *:443>\n ServerName " + shop + "\n DocumentRoot " + root + "\n</VirtualHost>\n"
	for file, want := range map[string]check.Status{
		"/auth.json": check.Fail, "/locales/en/auth.json": check.Pass, "/vendor/x/installer.php": check.Pass, "/installer.php": check.Fail, "/app/.npmrc": check.Fail, "/downloads/.npmrc": check.Pass,
	} {
		f := webFake(conf, map[string]sys.HTTPResponse{"https://" + shop + "/": html("<html>ok")})
		f.Infos[root+file] = sys.FileInfo{Path: root + file, Mode: 0o644}
		if r := one(t, "WEB-DOC-003", f); r.Status != want {
			t.Errorf("%s: want %s, got %+v", file, want, r)
		}
	}
}

func TestReferrerPolicyValues(t *testing.T) {
	for v, want := range map[string]check.Status{
		"":                                check.Fail,
		"unsafe-url":                      check.Fail,
		"no-referrer-when-downgrade":      check.Fail,
		"no-referrer, unsafe-url":         check.Fail,
		"origin":                          check.Pass,
		"origin-when-cross-origin":        check.Pass,
		"strict-origin-when-cross-origin": check.Pass,
		"no-referrer-when-downgrade, strict-origin-when-cross-origin": check.Pass, // the later value wins
	} {
		if r := one(t, "WEB-HDR-005", homePage("<html>ok", "Referrer-Policy", v)); r.Status != want {
			t.Errorf("%q: want %s, got %+v", v, want, r)
		}
	}
}

func TestInternalDetailsInHeaders(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        check.Status
	}{
		{"X-Debug-Token", "a1b2c3", check.Fail},
		{"X-Debug-Token-Link", "https://" + shop + "/_profiler/a1b2c3", check.Fail},
		{"X-ChromeLogger-Data", "eyJ2ZXJzaW9uIjoiNC4wIn0=", check.Fail},
		{"X-ChromePhp-Data", "eyJ2ZXJzaW9uIjoiNC4wIn0=", check.Fail},
		{"X-Backend-Server", "10.1.2.3:8080", check.Fail},
		{"X-Forwarded-For", "203.0.113.5,10.0.0.2", check.Fail}, // no space between them
		{"X-Route", "10.0.0.2.", check.Fail},
		{"Via", "1.1 192.168.4.5 (squid)", check.Fail},
		{"Link", "<http://172.16.0.9/a.css>; rel=preload", check.Fail},
		{"Via", "1.1 varnish", check.Pass},
		{"X-Served-By", "203.0.113.9", check.Pass},         // public
		{"X-Backend-Server", "172.32.0.1", check.Pass},     // outside the private range
		{"X-App", "shop/10.0.3.1", check.Pass},             // a version
		{"X-Build-Version", "10.0.3.1", check.Pass},        // a version
		{"X-Build", "10.0.3.1.7", check.Pass},              // not an address
		{"Set-Cookie", "srv=10.1.2.3; Secure", check.Pass}, // cookie values are not looked at
		{"X-Trace", "v10.0.0.1", check.Pass},
	} {
		r := one(t, "WEB-HDR-007", homePage("<html>ok", tc.name, tc.value))
		if r.Status != tc.want {
			t.Errorf("%s: %s: want %s, got %+v", tc.name, tc.value, tc.want, r)
		}
		if strings.Contains(strings.Join(r.Evidence, " "), "eyJ2") {
			t.Errorf("the log data must not be repeated: %v", r.Evidence)
		}
	}
	redirect := func(loc string) check.Status {
		f := homePage("")
		f.HTTPResp["https://"+shop+"/"] = sys.HTTPResponse{Status: 302, Header: http.Header{"Location": {loc}, "X-Powered-By": {"PHP/8.3.1"}}}
		return one(t, "WEB-HDR-007", f).Status
	}
	if s := redirect("http://10.0.0.8/login"); s != check.Fail {
		t.Errorf("a private address in Location: got %s", s)
	}
	if s := redirect("https://" + shop + "/en/"); s != check.Skip {
		t.Errorf("another redirect stays skipped: got %s", s)
	}
}

// Checks that look for a mark in an answer do not pass on an answer that was
// not read to its end, unless its kind or status already decides.
func TestCutAnswersAreIncomplete(t *testing.T) {
	text := http.Header{"Content-Type": {"text/plain"}}
	page := http.Header{"Content-Type": {"text/html"}}
	long := strings.Repeat("x", maxPageBody)
	for _, tc := range []struct {
		id, path string
		r        sys.HTTPResponse
		want     check.Status
	}{
		{"WEB-EXP-004", "/dump.sql", sys.HTTPResponse{Status: 200, Header: text, Body: long, Truncated: true}, check.Incomplete},
		{"WEB-EXP-004", "/dump.sql", sys.HTTPResponse{Status: 200, Header: text, Body: "CREATE TABLE a", Truncated: true}, check.Fail},
		{"WEB-EXP-004", "/dump.sql", sys.HTTPResponse{Status: 404, Header: text, Body: long, Truncated: true}, check.Pass},
		{"WEB-EXP-004", "/dump.sql", sys.HTTPResponse{Status: 200, Header: page, Body: long, Truncated: true}, check.Pass},
		{"WEB-EXP-003", "/info.php", sys.HTTPResponse{Status: 200, Header: page, Body: "<html>", Truncated: true}, check.Incomplete},
		{"WEB-EXP-012", baselinePath, sys.HTTPResponse{Status: 500, Header: page, Body: long, Truncated: true}, check.Incomplete},
		{"WEB-EXP-012", baselinePath, sys.HTTPResponse{Status: 500, Header: page, Body: "<html>"}, check.Pass},
		{"WEB-CMS-001", "/readme.html", sys.HTTPResponse{Status: 200, Header: page, Body: "<html>", Truncated: true}, check.Incomplete},
		{"WEB-CMS-001", "/", sys.HTTPResponse{Status: 200, Header: page, Body: "<html><head>", Truncated: true}, check.Incomplete},
		{"WEB-CMS-001", "/", sys.HTTPResponse{Status: 200, Header: page, Body: "<html><head></head>" + long, Truncated: true}, check.Pass},
		{"WEB-CMS-002", "/xmlrpc.php", sys.HTTPResponse{Status: 200, Header: text, Truncated: true}, check.Incomplete},
		{"WEB-CMS-010", "/administrator/manifests/files/joomla.xml", sys.HTTPResponse{Status: 200, Header: text, Body: "<x>", Truncated: true}, check.Incomplete},
		{"WEB-CMS-011", "/core/CHANGELOG.txt", sys.HTTPResponse{Status: 200, Header: text, Truncated: true}, check.Incomplete},
		{"WEB-SEC-001", "/.well-known/security.txt", sys.HTTPResponse{Status: 200, Header: text, Truncated: true}, check.Incomplete},
	} {
		if check.Get(tc.id) == nil {
			t.Errorf("no check %s", tc.id)
			continue
		}
		f := homePage("<html><head></head>ok")
		f.HTTPResp["https://"+shop+tc.path] = tc.r
		if r := one(t, tc.id, f); r.Status != tc.want {
			t.Errorf("%s %s status %d: want %s, got %+v", tc.id, tc.path, tc.r.Status, tc.want, r)
		}
	}
}

// Every check gets its own wrapped system, and all of them still share one
// visit to the home page.
func TestChecksShareOneHomePageRequest(t *testing.T) {
	f := homePage("<html></html>")
	for _, id := range []string{"WEB-HDR-001", "WEB-HDR-005", "WEB-PHP-001", "WEB-EXP-007"} {
		check.Get(id).Run(t.Context(), f)
	}
	seen := map[sys.HTTPRequest]int{}
	for _, r := range f.Requests {
		seen[r]++
	}
	if len(seen) == 0 {
		t.Fatal("no request was made")
	}
	for r, n := range seen {
		if n > 1 {
			t.Errorf("%+v was requested %d times", r, n)
		}
	}
}
