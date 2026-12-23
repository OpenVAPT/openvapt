package web

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// Checks of what the home page itself loads: plain HTTP content on an HTTPS
// page, third-party files without an integrity value, and files from domains
// reported to have served malware. They read the home page response the scan
// already holds and make no request of their own.

var (
	refMixedContent = check.Ref{Title: "W3C, Mixed Content", URL: "https://www.w3.org/TR/mixed-content/"}
	refUpgrade      = check.Ref{Title: "W3C, Upgrade Insecure Requests", URL: "https://www.w3.org/TR/upgrade-insecure-requests/"}
	refSRI          = check.Ref{Title: "W3C, Subresource Integrity", URL: "https://www.w3.org/TR/sri/"}
	refThirdPartyJS = check.Ref{Title: "OWASP Third Party JavaScript Management Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html"}
	refSansec       = check.Ref{Title: "Sansec, Polyfill Supply Chain Attack Hits 100K+ Sites", URL: "https://sansec.io/research/polyfill-supply-chain-attack"}
	refCloudflarePF = check.Ref{Title: "Cloudflare, Automatically Replacing polyfill.io Links With Cloudflare's Mirror for a Safer Internet", URL: "https://blog.cloudflare.com/automatically-replacing-polyfill-io-links-with-cloudflares-mirror-for-a-safer-internet/"}
)

// malwareDomains are script hosts, and the hosts their injected code calls,
// named in the Sansec report cited by WEB-SEC-003. Subdomains count too.
// Add a domain only with a public report to cite.
var malwareDomains = []string{"polyfill.io", "bootcdn.net", "bootcss.com", "staticfile.net", "staticfile.org", "unionadjs.com",
	"xhsbpza.com", "union.macoms.la", "newcrbpc.com", "googie-anaiytics.com", "data-1283.com", "data-1028.com", "cdnboostcache.com"}

func malwareDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range malwareDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return d
		}
	}
	return ""
}

// fullVersion matches a three-part version in a path, and packageVersion the
// version after a package name, with nothing before it that makes it a range
// (^, ~, =, >, <).
var (
	fullVersion    = regexp.MustCompile(`(^|[/_.-])v?\d+\.\d+\.\d+([/._+-]|$)`)
	packageVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+([+-][0-9A-Za-z.+-]*)?$`)
)

// fixedVersion reports whether a path names one release of a file, such as
// /ajax/libs/jquery/3.7.1/ or /npm/bootstrap@5.3.3/. Only such a file keeps
// its content, so only there does an integrity value keep working. In
// /npm/lib@2/ and /npm/lib@2.6/ the version is a range that moves on, and
// what stands after the @ decides for the whole path.
func fixedVersion(path string) bool {
	found := false
	for _, seg := range strings.Split(path, "/") {
		if i := strings.LastIndexByte(seg, '@'); i > 0 { // at 0 it is a scope, as in @babel/core
			if !packageVersion.MatchString(seg[i+1:]) {
				return false
			}
			found = true
		}
	}
	return found || fullVersion.MatchString(path)
}

const cutMsg = "Nothing was found in the part of the home page the scan read; the page is longer than 64 KiB or 20000 tags, or the answer broke off"

// pageRule judges the addresses a home page loads. bad and notes are
// evidence lines.
func pageRule(httpsOnly bool, failMsg, passMsg string, judge func(Site, []pageLoad) (bad, notes []string)) func(context.Context, sys.System) []check.Result {
	return func(ctx context.Context, s sys.System) []check.Result {
		return ForEachSite(ctx, s, func(st Site) check.Result {
			if httpsOnly && !st.HTTPS {
				return check.SkipR(st.Name, "Site not served over HTTPS (see WEB-TLS-001)")
			}
			if r, skip := st.Redirected(); skip {
				return r
			}
			if !HTML(st.Home) {
				return check.SkipR(st.Name, "The home page is not an HTML page")
			}
			loads, whole := pageLoads(st)
			bad, notes := judge(st, loads)
			switch {
			case len(bad) > 0:
				return check.FailR(st.Name, failMsg, firstLines(bad)...)
			case !whole:
				return check.IncompleteR(st.Name, cutMsg, firstLines(notes)...)
			}
			return check.PassR(st.Name, passMsg, firstLines(notes)...)
		})
	}
}

// firstLines drops repeats and keeps the first 20 lines.
func firstLines(l []string) []string {
	var out []string
	for _, v := range l {
		if !slices.Contains(out, v) {
			if len(out) == 20 {
				return append(out, "... and more")
			}
			out = append(out, v)
		}
	}
	return out
}

// pageScope is the shared closing part of the Detection texts.
const pageScope = " Links (a href) never count, and neither do elements inside comments, template or noscript. Content that a script adds later is not seen. Only the home page is judged, from the response the scan already holds; a redirect or a page that is not HTML is skipped. The evidence names the host and the last part of the path only. The scan reads at most 64 KiB and 20000 tags of a page, so a longer page without a hit, or an answer that breaks off, is Incomplete."

func init() {
	check.Register(&check.Check{
		ID:        "WEB-TLS-002",
		Title:     "HTTPS Home Page Uses Scripts, Frames or Forms Over Plain HTTP",
		Domain:    check.DomainWeb,
		Severity:  check.Medium,
		Category:  check.CatCrypto,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
		Summary:   "The home page is served over HTTPS but loads a script, stylesheet, frame or plugin object, or sends a form, over http://.",
		Rationale: "Content that travels over plain HTTP can be read and changed by anyone on the network path. A form that posts to http:// sends what the visitor typed, passwords included, without encryption, and a browser may give no more than a warning. Current browsers refuse to load scripts, stylesheets and frames over HTTP on an HTTPS page, so that part of the page is broken for them; a client that does load a script this way hands control of the page to the network.",
		Detection: "Reads the start tags of each HTTPS site's home page: script src, iframe and frame src, link href with rel stylesheet, object data, embed src, form action, and formaction on button and input. Addresses are resolved against the page and its base element. Fails when one is an http:// address, except on localhost or a loopback address, which browsers treat as trustworthy. An enforced Content-Security-Policy with upgrade-insecure-requests, in the response header or in a meta element in the head before the tag, passes: under that directive browsers request the https:// address instead, for loaded files and for forms to any host." + pageScope,
		Fix:       "Change each listed address to https:// after confirming the target answers there, or host the file yourself. As a safety net for old content send  Content-Security-Policy: upgrade-insecure-requests  (add the directive to the policy you already have).",
		Verify:    "curl -s https://<site>/ | grep -niE '<(script|iframe|frame|link|object|embed|form|button|input|base)[^>]*http://'  should print nothing.",
		Refs:      []check.Ref{refMixedContent, refUpgrade},
		Standards: check.Standards{CWE: []string{"CWE-319", "CWE-311"}, OWASP: []string{"A04:2025", "A02:2025"}, ASVS: []string{"12.2.1"}, WSTG: []string{"WSTG-CRYP-03"}, NIST: []string{"SC-8"}},
		Run: pageRule(true, "The HTTPS home page uses plain HTTP addresses", "The home page uses no script, stylesheet, frame, object or form over plain HTTP", func(st Site, loads []pageLoad) (bad, notes []string) {
			for _, l := range loads {
				if l.url.Scheme != "http" || loopbackHost(l.url.Hostname()) {
					continue
				}
				if l.upgraded {
					notes = append(notes, l.where()+" is upgraded to https by upgrade-insecure-requests")
					continue
				}
				bad = append(bad, l.where())
			}
			return bad, notes
		}),
	})

	check.Register(&check.Check{
		ID:        "WEB-SEC-002",
		Title:     "Third-Party Script or Stylesheet Without an Integrity Value",
		Domain:    check.DomainWeb,
		Severity:  check.Low,
		Category:  check.CatWebApp,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
		Summary:   "The home page loads a fixed version of a script or stylesheet from another party without an integrity value.",
		Rationale: "A script from a public file host runs with the same rights as your own code. If that host is taken over or its file is changed, the changed code runs for every visitor. With an integrity value (Subresource Integrity) the browser compares the file with a hash you chose and refuses it when they differ.",
		Detection: "Reads the start tags of each site's home page and looks at script src and link href with rel stylesheet whose host belongs to another party. A host counts as the site's own when it equals the site name or shares its last two labels. Fails when the path names one release and the tag has no integrity attribute with a sha256, sha384 or sha512 value. One release means a full three-part version such as 3.7.1; a shorter one after an @, such as lib@2.6, or one with a range sign, such as lib@^2.6.0, can deliver another file tomorrow. Those and other third-party files, such as tag managers, payment scripts and font stylesheets, change without notice, so a hash would break them; they are listed as a note and do not fail. Files from a domain that WEB-SEC-003 lists are left to that check." + pageScope,
		Fix:       "Host the file on your own site, or add the hash and crossorigin attribute, for example  <script src=\"https://static.example/lib/3.7.1/lib.min.js\" integrity=\"sha384-<hash>\" crossorigin=\"anonymous\"></script> . Compute it with  openssl dgst -sha384 -binary lib.min.js | openssl base64 -A . Where the address holds a version range, name the full version first. Do not add a hash to a file the host builds on request, such as a combined or automatically minified one, since its bytes can change. Remove third-party scripts you no longer use.",
		Verify:    "curl -s https://<site>/ | grep -niE '<(script|link)[^>]*https?://'  shows an integrity attribute on each versioned third-party file.",
		Refs:      []check.Ref{refSRI, refThirdPartyJS},
		Standards: check.Standards{CWE: []string{"CWE-353", "CWE-829"}, OWASP: []string{"A08:2025", "A03:2025"}, ASVS: []string{"3.6.1"}, NIST: []string{"SI-7", "SR-3"}},
		Run: pageRule(false, "Versioned third-party files are loaded without an integrity value", "No versioned third-party script or stylesheet lacks an integrity value", func(st Site, loads []pageLoad) (bad, notes []string) {
			for _, l := range loads {
				host := l.url.Hostname()
				if l.kind != "script" && l.kind != "stylesheet" || l.integrity || sameOwner(st.Name, host) || loopbackHost(host) || malwareDomain(host) != "" {
					continue
				}
				if fixedVersion(l.url.Path) {
					bad = append(bad, l.where())
				} else {
					notes = append(notes, l.where()+" is loaded from another party and has no fixed version")
				}
			}
			return bad, notes
		}),
	})

	check.Register(&check.Check{
		ID:        "WEB-SEC-003",
		Title:     "Home Page Loads Code From a Domain Reported to Have Served Malware",
		Domain:    check.DomainWeb,
		Severity:  check.High,
		Category:  check.CatWebApp,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
		Summary:   "The home page loads a script, stylesheet, frame or object from a domain that public reports name as a source of injected malware.",
		Rationale: "In 2024 the domain polyfill.io, which many sites used for a small compatibility script, was sold, and public reports then found it serving code that sent some visitors to other sites. The same reports name further public script hosts. The injected code was often sent only to phones or only at certain hours, so a page can look normal in a test. A domain that has been taken away from its owner can be handed to someone else later, so an old reference stays a risk.",
		Detection: "Reads the start tags of each site's home page and compares the host of each script, stylesheet, frame and object with a fixed list: " + strings.Join(malwareDomains, ", ") + ", and their subdomains. The list is compiled into OpenVAPT from the public report under References, is short, and does not replace a malware scanner. A script or stylesheet with an integrity value passes, because the browser refuses a changed file. The domain is not contacted, and nothing is said about what it serves today." + pageScope,
		Fix:       "Remove the reference. Current browsers need no polyfill for most sites; where a library is still required, host the file on your own site from its official release. Then look for the same domain in templates, themes and plugins, and review what visitors received while the reference was there.",
		Verify:    "curl -s https://<site>/ | grep -niE '" + strings.ReplaceAll(strings.Join(malwareDomains[:6], "|"), ".", "\\.") + "'  should print nothing.",
		Refs:      []check.Ref{refSansec, refCloudflarePF, refThirdPartyJS},
		Standards: check.Standards{CWE: []string{"CWE-829", "CWE-506"}, OWASP: []string{"A03:2025", "A08:2025"}, ASVS: []string{"3.6.1"}, NIST: []string{"SI-3", "SI-7", "SR-3"}},
		Run: pageRule(false, "The home page loads content from a domain reported to have served malware", "No content is loaded from a domain on the built-in list", func(st Site, loads []pageLoad) (bad, notes []string) {
			for _, l := range loads {
				if d := malwareDomain(l.url.Hostname()); d != "" && l.kind != "form" && !l.integrity {
					bad = append(bad, l.where()+" ("+d+" is on the list)")
				}
			}
			return bad, notes
		}),
	})
}
