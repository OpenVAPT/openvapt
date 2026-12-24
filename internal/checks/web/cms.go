package web

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// wpReadmeRe matches the signature of WordPress's own readme.html: the logo
// heading followed by the version line, for example
// <h1 id="logo"><a href="https://wordpress.org/">WordPress</a><br /> Version 6.4</h1>.
var wpReadmeRe = regexp.MustCompile(`(?is)<h1 id="logo">.{0,200}?wordpress.{0,200}?version\s+(\d+(?:\.\d+)+)`)

// wpReadmeVersion returns the version stated by a WordPress readme.html.
func wpReadmeVersion(body string) (string, bool) {
	if m := wpReadmeRe.FindStringSubmatch(body); m != nil {
		return m[1], true
	}
	return "", false
}

func today() string { return time.Now().UTC().Format("2006-01-02") }

func init() {
	check.Register(&check.Check{
		ID:        "WEB-CMS-001",
		Title:     "WordPress Version Disclosed",
		Domain:    check.DomainWeb,
		Severity:  check.Low,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Summary:   "Checks whether WordPress sites reveal their exact version in the page or in readme.html.",
		Rationale: "The version number lets automated tools pick matching exploits for outdated cores and plugins.",
		Detection: "Looks for the WordPress generator meta tag on the home page and requests /readme.html, which counts only when it carries the WordPress readme signature (the logo heading and a Version line), so a soft-404 page that merely mentions WordPress does not fire." + cutDetection,
		Fix:       "Keep WordPress updated (automatic minor updates on). Remove the generator tag (remove_action('wp_head','wp_generator')) and delete readme.html after each update, or block it at the web server.",
		Verify:    "curl -s https://<site>/ | grep -i 'name=\"generator\"'",
		Refs:      []check.Ref{{Title: "WordPress Developer Resources, Hardening WordPress", URL: "https://developer.wordpress.org/advanced-administration/security/hardening/"}},
		Standards: check.Standards{CWE: []string{"CWE-497"}, OWASP: []string{"A02:2025", "A03:2025"}, ASVS: []string{"13.4.6"}, WSTG: []string{"WSTG-INFO-08"}, NIST: []string{"CM-7", "SI-11"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			gen := regexp.MustCompile(`(?i)<meta name="generator" content="WordPress ([\d.]+)"`)
			return ForEachSite(ctx, s, func(st Site) check.Result {
				var ev []string
				if m := gen.FindStringSubmatch(st.Home.Body); m != nil {
					ev = append(ev, "generator tag: WordPress "+m[1])
				}
				// The generator tag stands in the head of the page.
				cut := st.Home.Truncated && !strings.Contains(strings.ToLower(st.Home.Body), "</head")
				r, err := st.Get(ctx, s, "/readme.html")
				if err == nil && r.Status == 200 {
					cut = cut || cutBody(r)
					if v, ok := wpReadmeVersion(r.Body); ok {
						ev = append(ev, "/readme.html is public and states WordPress "+v)
					}
				}
				if len(ev) > 0 {
					return check.FailR(st.Name, "WordPress version is disclosed", ev...)
				}
				if cut {
					return check.IncompleteR(st.Name, cutBodyMsg)
				}
				if noAnswer(err) {
					return check.IncompleteR(st.Name, noAnswerMsg, "/readme.html: no answer")
				}
				return check.PassR(st.Name, "No WordPress version disclosure found")
			})
		},
	})

	check.Register(&check.Check{
		ID:        "WEB-CMS-002",
		Title:     "WordPress XML-RPC Interface Enabled",
		Domain:    check.DomainWeb,
		Severity:  check.Low,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
		Summary:   "Checks whether xmlrpc.php answers on WordPress sites.",
		Rationale: "XML-RPC allows many password guesses in one request (system.multicall) and is abused for pingback amplification. Few sites still need it.",
		Detection: "Sends one GET to /xmlrpc.php; the standard reply 'XML-RPC server accepts POST requests only.' confirms it is enabled. No XML-RPC call is made." + cutDetection,
		Fix:       "Block it at the web server (<Files xmlrpc.php> Require all denied </Files>) or disable it with a security plugin, unless Jetpack or the mobile app needs it.",
		Verify:    "curl -s https://<site>/xmlrpc.php  should return 403 or 404.",
		Refs:      []check.Ref{{Title: "WordPress Developer Resources, Brute Force Attacks (XML-RPC)", URL: "https://developer.wordpress.org/advanced-administration/security/brute-force/"}},
		Standards: check.Standards{CWE: []string{"CWE-307"}, OWASP: []string{"A07:2025"}, NIST: []string{"AC-7", "CM-7"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return ForEachSite(ctx, s, func(st Site) check.Result {
				r, err := st.Get(ctx, s, "/xmlrpc.php")
				if err == nil && regexp.MustCompile(`XML-RPC server accepts POST`).MatchString(r.Body) {
					return check.FailR(st.Name, "xmlrpc.php is enabled")
				}
				if err == nil && r.Truncated && r.Status < 400 {
					return check.IncompleteR(st.Name, cutBodyMsg)
				}
				if noAnswer(err) {
					return check.IncompleteR(st.Name, noAnswerMsg, "/xmlrpc.php: no answer")
				}
				return check.PassR(st.Name, "xmlrpc.php is not reachable")
			})
		},
	})
}
