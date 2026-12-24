// Package web contains checks against the websites this machine serves.
//
// Sites are discovered from the local Apache, nginx or LiteSpeed config
// (collect.WebTargets). Every request goes to 127.0.0.1, on the port the
// site's own configuration names, with the site name in the Host header.
// Only GET requests (and one HEAD request) for fixed paths are sent: no
// payloads, no form submissions, no guessing of passwords.
package web

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

var refSecureHeaders = check.Ref{Title: "OWASP Secure Headers Project", URL: "https://owasp.org/projects/secure-headers-project"}
var refHTTPHeadersCS = check.Ref{Title: "OWASP HTTP Headers Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"}
var refMDN = func(h string) check.Ref {
	return check.Ref{Title: "MDN Web Docs, " + h, URL: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/" + h}
}

// Site is one website with its home page response over HTTPS (preferred)
// or HTTP.
type Site struct {
	Name  string
	HTTPS bool
	// Port is the loopback port the site was fetched on, from its own
	// listen or <VirtualHost> directive.
	Port string
	Home sys.HTTPResponse
	// plain holds what every plain HTTP port of this name answered.
	plain []fetched
}

// fetched is one configured target and what its home page answered.
type fetched struct {
	site Site
	err  error
	// other marks a block on another address, when a block of the same name
	// and port did answer.
	other bool
}

// label is the target name of a result about this block.
func (f fetched) label() string {
	if f.other {
		return f.site.Label() + collect.OtherAddress
	}
	return f.site.Label()
}

// Label names the site in results: the host name, with the port when it is
// not the default for the scheme, so a finding on :8443 is not mistaken for
// one on the default site.
func (st Site) Label() string { return st.request("/").HostHeader() }

func (st Site) request(path string) sys.HTTPRequest {
	scheme := "http"
	if st.HTTPS {
		scheme = "https"
	}
	return sys.HTTPRequest{Scheme: scheme, Vhost: st.Name, Port: st.Port, Path: path}
}

var cache sync.Map // key: System -> *siteScan

// siteScan is the discovery of one scan. Checks run side by side, and turn
// lets one of them make the requests while the others wait, so each home page
// is requested once. A check that runs out of time leaves what it has.
type siteScan struct {
	turn chan struct{}
	got  map[collect.WebTarget]fetched
	done *discovered
}

// discovered is the result of one site discovery: the sites whose home
// page answered, and the configured targets that did not (reported as
// Incomplete by every site check, never silently dropped).
type discovered struct {
	sites  []Site
	failed []check.Result
}

// Sites fetches the home page of every local site once per scan and caches
// it, so twenty header checks cost one request per site, not twenty.
func Sites(ctx context.Context, s sys.System) []Site { return discover(ctx, s).sites }

func discover(ctx context.Context, s sys.System) discovered {
	s = sys.Base(s)
	v, _ := cache.LoadOrStore(s, &siteScan{turn: make(chan struct{}, 1), got: map[collect.WebTarget]fetched{}})
	scan := v.(*siteScan)
	select {
	case scan.turn <- struct{}{}:
		defer func() { <-scan.turn }()
	case <-ctx.Done():
		return discovered{} // the engine reports the timeout
	}
	if scan.done != nil {
		return *scan.done
	}
	var d discovered
	// One site per name and port. A name that answers over https is judged
	// over https only, which is what visitors should reach (WEB-TLS-001
	// checks the redirect); its http targets are fetched but not judged.
	var all []fetched
	plain := map[string][]fetched{}
	httpsOK := map[string]bool{}
	judged := map[string]bool{}
	for _, t := range collect.WebTargets(s) {
		f, ok := scan.got[t]
		if !ok {
			f.site = Site{Name: t.Name, HTTPS: t.Scheme == "https", Port: t.Port}
			if t.OffLoopback {
				f.err = collect.ErrOffLoopback
				f.other = !collect.OffLoopback(s, t.Name, t.Port)
			} else {
				f.site.Home, f.err = s.HTTPDo(ctx, f.site.request("/"))
			}
			if ctx.Err() != nil {
				return discovered{} // stopped: this answer says nothing about the site
			}
			scan.got[t] = f
		}
		httpsOK[t.Name] = httpsOK[t.Name] || f.site.HTTPS && f.err == nil
		if !f.site.HTTPS {
			plain[t.Name] = append(plain[t.Name], f)
		}
		all = append(all, f)
	}
	for _, f := range all {
		if f.err == nil && (f.site.HTTPS || !httpsOK[f.site.Name]) {
			judged[f.site.Name] = true
			f.site.plain = plain[f.site.Name]
			d.sites = append(d.sites, f.site)
		}
	}
	for _, f := range all {
		if f.err == nil || !f.site.HTTPS && (httpsOK[f.site.Name] || judged[f.site.Name] && !f.other) {
			continue // answered, or the name answered on another target
		}
		if errors.Is(f.err, collect.ErrOffLoopback) {
			d.failed = append(d.failed, check.IncompleteR(f.label(), "Not assessed: "+f.err.Error()))
			continue
		}
		req := f.site.request("/")
		d.failed = append(d.failed, check.IncompleteR(f.site.Label(), "Configured site did not answer over "+req.Scheme+" on 127.0.0.1 port "+req.EffectivePort()+"; it was not assessed"))
	}
	for _, g := range collect.WebGaps(s) {
		d.failed = append(d.failed, check.IncompleteR("web server configuration", g))
	}
	scan.done = &d
	return d
}

// ForEachSite runs fn for every reachable site, adds an Incomplete result
// for every configured site that did not answer, or returns a single Skip
// when the configuration names no site at all.
func ForEachSite(ctx context.Context, s sys.System, fn func(Site) check.Result) []check.Result {
	d := discover(ctx, s)
	if len(d.sites) == 0 && len(d.failed) == 0 {
		return []check.Result{check.SkipR("web", "No websites found in the local web server configuration")}
	}
	out := make([]check.Result, 0, len(d.sites)+len(d.failed))
	for _, site := range d.sites {
		r := fn(site)
		// Checks name their result after st.Name; a site on a port other
		// than the scheme default is shown with that port.
		if r.Target == site.Name {
			r.Target = site.Label()
		}
		out = append(out, r)
	}
	return append(out, d.failed...)
}

// Get fetches a path from a site using the same scheme as its home page.
func (st Site) Get(ctx context.Context, s sys.System, path string) (sys.HTTPResponse, error) {
	return s.HTTPDo(ctx, st.request(path))
}

// Head requests a path with HEAD, so only the status line and headers come
// back and the body is never transferred.
func (st Site) Head(ctx context.Context, s sys.System, path string) (sys.HTTPResponse, error) {
	r := st.request(path)
	r.HeadersOnly = true
	return s.HTTPDo(ctx, r)
}

// GetWithProbeOrigin fetches a path with the one fixed Origin request
// header (sys.ProbeOrigin).
func (st Site) GetWithProbeOrigin(ctx context.Context, s sys.System, path string) (sys.HTTPResponse, error) {
	r := st.request(path)
	r.Origin = true
	return s.HTTPDo(ctx, r)
}

// HTML reports whether a response looks like an HTML page (used to ignore
// "soft 404" pages that return 200 for every path).
func HTML(r sys.HTTPResponse) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "text/html") ||
		strings.Contains(strings.ToLower(r.Body[:min(len(r.Body), 512)]), "<html")
}

// Redirected reports whether the home page answered with a redirect. Body
// and header checks then skip the site (WEB-CK-001 and WEB-HDR-001 do not,
// because browsers store cookies and honour HSTS on redirects): a redirect response says little
// about the headers of the page users finally see, and following it would
// leave the fixed set of local requests this scan makes.
func (st Site) Redirected() (check.Result, bool) {
	if st.Home.Status >= 300 && st.Home.Status < 400 {
		loc := st.Home.Header.Get("Location")
		return check.SkipR(st.Name, "Home page redirects (HTTP "+itoa(st.Home.Status)+") to "+orNone(loc)+"; headers of the final page were not evaluated"), true
	}
	return check.Result{}, false
}

func orNone(s string) string {
	if s == "" {
		return "(no Location header)"
	}
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
