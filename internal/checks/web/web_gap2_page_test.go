package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

const tlsVhost = "<VirtualHost *:443>\n ServerName " + shop + "\n</VirtualHost>\n"

func homePage(body string, hdr ...string) *sys.Fake {
	r := html(body)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	return webFake(tlsVhost, map[string]sys.HTTPResponse{"https://" + shop + "/": r})
}

func TestScanTags(t *testing.T) {
	for body, want := range map[string]string{
		`<P Class=a><img src='x>y.png' alt="a > b"/>`:                "p img",
		`<!-- <script src=a></script> --><b>`:                        "b",
		`<!--><i><!---><b>`:                                          "i b",
		`<script>if (a<b) document.write("<iframe src=x>")</script>`: "script",
		`<script>x</scripty><u></SCRIPT ><b>`:                        "script b",
		`<style>a:before{content:"<b>"}</style><i>`:                  "style i",
		`<title><b></title><i>`:                                      "title i",
		`<textarea><form action=x></textarea>`:                       "textarea",
		`<template><iframe src=x></iframe></template><b>`:            "template b",
		`<iframe src=a><script src=x></script></iframe><b>`:          "iframe b", // shown by no browser
		`<svg><script/></svg><b>`:                                    "svg script b",
		`<svg/><script/><i></script><b>`:                             "svg script b", // outside svg the slash means nothing
		`<noscript><iframe src=x></iframe></noscript><b>`:            "noscript b",
		`1 < 2 </p><b`:           "",
		`<a href="unterminated>`: "",
		`<!-- open <b>`:          "",
		`<br/><hr / >`:           "br hr",
		`<`:                      "",
	} {
		var got []string
		tags, _ := scanTags(body)
		for _, tag := range tags {
			got = append(got, tag.name)
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%q: want %q, got %q", body, want, s)
		}
	}
	tags, _ := scanTags("<A HREF = 'http&#58;//x/?a=1&amp;b=2' href=second data-x disabled>")
	tag := tags[0]
	if tag.attr["href"] != "http://x/?a=1&b=2" || tag.attr["data-x"] != "" || len(tag.attr) != 3 {
		t.Errorf("attributes: %+v", tag.attr)
	}
}

// Hostile input must not stop the scanner or take long.
func TestScanTagsBounded(t *testing.T) {
	for _, s := range []string{"<", "<a ", "<a b=\"", "</script", "<script></", "<!--", "<x/", "<template><"} {
		scanTags(strings.Repeat(s, maxPageBody/len(s)))
	}
	if tags, whole := scanTags(strings.Repeat("<b>", maxPageTags+1)); len(tags) != maxPageTags || whole {
		t.Errorf("%d tags kept, whole %v", len(tags), whole)
	}
	if tags, whole := scanTags(strings.Repeat("<b>", maxPageTags)); len(tags) != maxPageTags || !whole {
		t.Errorf("%d tags kept, whole %v", len(tags), whole)
	}
}

func FuzzScanTags(f *testing.F) {
	f.Add(`<script src="a">x</script><base href=//b><form action='c'>`)
	f.Fuzz(func(t *testing.T, body string) { pageLoads(Site{Name: shop, HTTPS: true, Home: html(body)}) })
}

func TestMixedContent(t *testing.T) {
	for body, want := range map[string]check.Status{
		`<script src="http://cdn.example.test/a.js"></script>`:                             check.Fail,
		`<script src=HTTP://cdn.example.test/a.js></script>`:                               check.Fail,
		`<script src="http&colon;//cdn.example.test/a.js"></script>`:                       check.Fail,
		`<iframe src='http://www.example.test/'></iframe>`:                                 check.Fail,
		`<link rel="alternate stylesheet" href="http://cdn.example.test/a">`:               check.Fail,
		`<object data="http://cdn.example.test/a.swf"></object>`:                           check.Fail,
		`<form action="http://` + shop + `/login" method=post>`:                            check.Fail,
		`<form action="/x"><button formaction="http://www.example.test/">`:                 check.Fail,
		`<base href="http://` + shop + `/"><script src="js/a.js"></script>`:                check.Fail,
		`<a href="http://www.example.test/">x</a><form action="/login">`:                   check.Pass,
		`<link rel="canonical" href="http://` + shop + `/">`:                               check.Pass,
		`<img src="http://cdn.example.test/a.png">`:                                        check.Pass, // browsers upgrade images
		`<script src="//cdn.example.test/a.js"></script>`:                                  check.Pass,
		`<script src="https://cdn.example.test/a.js?u=http://x/"></script>`:                check.Pass,
		`<script src="http://127.0.0.1:8080/a.js"></script>`:                               check.Pass,
		`<!-- <script src="http://cdn.example.test/a.js"></script> -->`:                    check.Pass,
		`<script>var u = '<form action="http://www.example.test/">';</script>`:             check.Pass,
		`<iframe src="/map"><script src="http://cdn.example.test/a.js"></script></iframe>`: check.Pass, // text no browser runs
		`<svg><script/></svg><script src="http://cdn.example.test/a.js"></script>`:         check.Fail,
		`<form method="dialog" action="http://www.example.test/">`:                         check.Pass,
	} {
		r := one(t, "WEB-TLS-002", homePage("<html>"+body))
		if r.Status != want {
			t.Errorf("%s: want %s, got %s %v", body, want, r.Status, r.Evidence)
		}
	}
	// The evidence never holds a query string.
	r := one(t, "WEB-TLS-002", homePage(`<html><form action="http://www.example.test/reset?token=abc123">`))
	if s := strings.Join(r.Evidence, " "); strings.Contains(s, "abc123") || !strings.Contains(s, "www.example.test/reset") {
		t.Errorf("evidence: %s", s)
	}
	// Nor the folders, or a long random name.
	for src, want := range map[string]string{
		"http://cdn.example.test/u/s3cr3t/app.js":                      "script http://cdn.example.test/.../app.js",
		"http://cdn.example.test/k/9f8e7d6c5b4a39281706f5e4d3c2b1a0":   "script http://cdn.example.test/.../[...]",
		"http://cdn.example.test/a.9f8e7d6c5b4a39281706f5e4d3c2b1a.js": "script http://cdn.example.test/a.[...].js",
		"http://cdn.example.test/a/v3/":                                "script http://cdn.example.test/.../v3/",
		"http://cdn.example.test":                                      "script http://cdn.example.test/",
	} {
		r := one(t, "WEB-TLS-002", homePage(`<html><script src="`+src+`"></script>`))
		if len(r.Evidence) != 1 || r.Evidence[0] != want {
			t.Errorf("%s: want %q, got %q", src, want, r.Evidence)
		}
	}
}

func TestMixedContentUpgrade(t *testing.T) {
	const js, form = `<script src="http://cdn.example.test/a.js"></script>`, `<form action="http://www.example.test/">`
	const meta = `<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">`
	for _, tc := range []struct {
		body, header, value string
		want                check.Status
	}{
		{js + form, "Content-Security-Policy", "default-src 'self'; Upgrade-Insecure-Requests", check.Pass}, // forms to other hosts too
		{js, "Content-Security-Policy", "default-src 'self', upgrade-insecure-requests", check.Pass},
		{js, "Content-Security-Policy-Report-Only", "upgrade-insecure-requests", check.Fail},
		{js, "Content-Security-Policy", "default-src https:", check.Fail},
		{"<head>" + meta + js + "</head><body>" + form, "", "", check.Pass},
		{"<head>" + js + meta + "</head>", "", "", check.Fail},   // named before the policy applies
		{"<head></head><body>" + meta + js, "", "", check.Fail},  // a policy in the body is ignored
		{"<head><!-- " + meta + " -->" + js, "", "", check.Fail}, // commented out
		{"<head><meta name=x content=upgrade-insecure-requests>" + js, "", "", check.Fail},
	} {
		if r := one(t, "WEB-TLS-002", homePage("<html>"+tc.body, tc.header, tc.value)); r.Status != tc.want {
			t.Errorf("%s with %s %s: want %s, got %s %v", tc.body, tc.header, tc.value, tc.want, r.Status, r.Evidence)
		}
	}
}

func TestThirdPartyIntegrity(t *testing.T) {
	const cdn = "https://cdn.example.org/ajax/libs/lib/3.7.1/lib.min.js"
	for body, want := range map[string]check.Status{
		`<script src="` + cdn + `"></script>`:                                               check.Fail,
		`<script src="` + cdn + `" integrity=""></script>`:                                  check.Fail,
		`<script src="` + cdn + `" integrity="md5-abc"></script>`:                           check.Fail,
		`<link rel=stylesheet href="https://cdn.example.org/npm/ui@5.3.3/dist/ui.css">`:     check.Fail,
		`<script src="https://code.example.org/lib-3.7.1.min.js"></script>`:                 check.Fail,
		`<script src="` + cdn + `" integrity="sha384-abc" crossorigin=anonymous></script>`:  check.Pass,
		`<script src="/js/lib/3.7.1/lib.js"></script>`:                                      check.Pass,
		`<script src="https://static.example.test/3.7.1/lib.js"></script>`:                  check.Pass, // the site's own domain
		`<link rel=preconnect href="https://cdn.example.org/3.7.1/">`:                       check.Pass,
		`<img src="https://cdn.example.org/3.7.1/a.png">`:                                   check.Pass,
		`<script src="https://cdn.example.org/npm/@scope/lib@v1.2.3-beta.1/a.js"></script>`: check.Fail,
		`<script src="https://cdn.example.org/npm/lib@2.6/dist/lib.js"></script>`:           check.Pass, // a range: a hash breaks the site later
		`<script src="https://cdn.example.org/npm/lib@^11.1.0/lib.js"></script>`:            check.Pass,
		`<script src="https://cdn.example.org/npm/lib@%7E1.2.3/lib.js"></script>`:           check.Pass,
		`<script src="https://cdn.example.org/npm/lib@2/dist/part-1.2.3.js"></script>`:      check.Pass,
		`<script src="https://cdn.example.org/lib/3.7/lib.js"></script>`:                    check.Pass,
		`<script src="https://cdn.bootcss.com/x/1.0.0/x.js"></script>`:                      check.Pass, // WEB-SEC-003 reports it
		`<script src="https://tags.example.org/gtag/js?id=G-1.2"></script>`:                 check.Pass, // changes without notice
		`<link rel=stylesheet href="https://fonts.example.org/css2?family=Inter:wght@400">`: check.Pass,
		`<script src="https://pay.example.org/v3/"></script>`:                               check.Pass,
		`<!--[if lt IE 9]><script src="` + cdn + `"></script><![endif]-->`:                  check.Pass,
	} {
		if r := one(t, "WEB-SEC-002", homePage("<html>"+body)); r.Status != want {
			t.Errorf("%s: want %s, got %s %v", body, want, r.Status, r.Evidence)
		}
	}
	r := one(t, "WEB-SEC-002", homePage(`<html><script src="https://pay.example.org/v3/"></script>`))
	if len(r.Evidence) != 1 {
		t.Errorf("an unversioned third-party script is noted: %v", r.Evidence)
	}
}

func TestMalwareDomain(t *testing.T) {
	for body, want := range map[string]check.Status{
		`<script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script>`:                  check.Fail,
		`<script src="//POLYFILL.io./v2/polyfill.js"></script>`:                               check.Fail,
		`<link rel=stylesheet href="https://cdn.staticfile.org/x/1.0.0/x.css">`:               check.Fail,
		`<script src="https://notpolyfill.io/a.js"></script>`:                                 check.Pass,
		`<script src="https://polyfill.io.example.test/a.js"></script>`:                       check.Pass,
		`<script src="https://cdnjs.cloudflare.com/polyfill/v3/polyfill.min.js"></script>`:    check.Pass,
		`<a href="https://polyfill.io/">notes</a><p>polyfill.io</p>`:                          check.Pass,
		`<!-- <script src="https://polyfill.io/v3/polyfill.js"></script> -->`:                 check.Pass,
		`<script src="https://cdn.bootcss.com/x/1.0.0/x.js" integrity="sha384-abc"></script>`: check.Pass,
	} {
		if r := one(t, "WEB-SEC-003", homePage("<html>"+body)); r.Status != want {
			t.Errorf("%s: want %s, got %s %v", body, want, r.Status, r.Evidence)
		}
	}
}

var pageIDs = []string{"WEB-TLS-002", "WEB-SEC-002", "WEB-SEC-003"}

func TestPageChecksLimits(t *testing.T) {
	long := "<html>" + strings.Repeat("x", maxPageBody)
	for _, id := range pageIDs {
		cut := func(body string) *sys.Fake {
			f := homePage(body)
			r := f.HTTPResp["https://"+shop+"/"]
			r.Truncated = true
			f.HTTPResp["https://"+shop+"/"] = r
			return f
		}
		for _, body := range []string{long[:maxPageBody], "<html><p>the connection broke"} {
			if r := one(t, id, cut(body)); r.Status != check.Incomplete {
				t.Errorf("%s: a cut page with no hit must be incomplete: %+v", id, r)
			}
		}
		if r := one(t, id, homePage(long[:maxPageBody])); r.Status != check.Pass {
			t.Errorf("%s: a page of exactly the limit is whole: %+v", id, r)
		}
		if r := one(t, id, homePage("<html>"+strings.Repeat("<b>", maxPageTags))); r.Status != check.Incomplete {
			t.Errorf("%s: a page with too many tags must be incomplete: %+v", id, r)
		}
		hit := `<html><script src="http://polyfill.io/3.7.1/a.js"></script>` + long
		if id == "WEB-SEC-002" {
			hit = strings.Replace(hit, "polyfill.io", "cdn.example.org", 1)
		}
		if r := one(t, id, cut(hit[:maxPageBody])); r.Status != check.Fail {
			t.Errorf("%s: a hit in a cut page still fails: %+v", id, r)
		}
		f := homePage("")
		f.HTTPResp["https://"+shop+"/"] = sys.HTTPResponse{Status: 302, Header: http.Header{"Location": {"/en/"}}}
		if r := one(t, id, f); r.Status != check.Skip {
			t.Errorf("%s: a redirect is skipped: %+v", id, r)
		}
		f.HTTPResp["https://"+shop+"/"] = sys.HTTPResponse{Status: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: "{}"}
		if r := one(t, id, f); r.Status != check.Skip {
			t.Errorf("%s: JSON is skipped: %+v", id, r)
		}
	}
	plain := webFake("<VirtualHost *:80>\n ServerName "+shop+"\n</VirtualHost>\n", map[string]sys.HTTPResponse{"http://" + shop + "/": html(`<html><form action="http://www.example.test/">`)})
	if r := one(t, "WEB-TLS-002", plain); r.Status != check.Skip {
		t.Errorf("a plain HTTP site has no mixed content: %+v", r)
	}
}
