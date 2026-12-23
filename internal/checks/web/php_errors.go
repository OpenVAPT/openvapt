package web

import (
	"context"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// phpHTMLError matches an error message as PHP prints it into a page: the
// kind in bold, then a message, a file path and a line number, both in bold.
// phpTextError is the same with html_errors off, at the start of a line.
// All three parts must be there; the words alone prove nothing.
var (
	phpHTMLError = regexp.MustCompile(`<b>(` + phpKinds + `)</b>: (?s:.{0,1000}?) in <b>(?:/|[A-Za-z]:\\)[^<>\n]{1,400}</b> on line <b>\d+</b>`)
	phpTextError = regexp.MustCompile(`(?m)^(?:PHP )?(` + phpKinds + `): (?s:.{0,1000}?) in (?:/|[A-Za-z]:\\)[^<>\n]{1,400} on line \d+`)
)

const phpKinds = `Fatal error|Recoverable fatal error|Parse error|Warning|Notice|Deprecated|Strict Standards`

// phpError returns the kind of PHP error message shown in body, or "". A
// message inside pre, code or textarea, or inside a comment, is text about
// an error, not one PHP printed.
func phpError(body string) string {
	for _, re := range []*regexp.Regexp{phpHTMLError, phpTextError} {
		for _, m := range re.FindAllStringSubmatchIndex(body, 50) {
			if !quotedAt(body[:m[0]]) {
				return body[m[2]:m[3]]
			}
		}
	}
	return ""
}

// quotedAt reports whether an element that shows sample text, or a comment,
// is still open at the end of before.
func quotedAt(before string) bool {
	l := strings.ToLower(before)
	for _, e := range []string{"pre", "code", "textarea", "script"} {
		if strings.LastIndex(l, "<"+e) > strings.LastIndex(l, "</"+e) {
			return true
		}
	}
	return strings.LastIndex(l, "<!--") > strings.LastIndex(l, "-->")
}

func init() {
	check.Register(&check.Check{
		ID: "WEB-PHP-001", Title: "PHP Displays Errors to Visitors", Domain: check.DomainWeb, Severity: check.Medium,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Summary:   "Checks whether PHP prints error messages into web pages, from its settings and from the pages themselves.",
		Rationale: "Error messages reveal file paths, SQL queries and code structure, and can leak data. They help attackers turn a small bug into a working exploit.",
		Detection: "Asks the PHP command-line binary for ini_get('display_errors') (the only PHP code OpenVAPT may run). Web PHP-FPM pools can use a different php.ini, so it also looks at two pages of each site that the scan already requests: the home page and the answer for a path that cannot exist. Fails when a page holds a PHP error message with all three of its parts: the kind (such as Warning or Fatal error), an absolute file path and a line number. Messages inside pre, code, textarea, script or a comment are ignored. The evidence names the page and the kind of message, never its text or path. The scan reads at most 64 KiB of a page, so a longer page without a hit is Incomplete.",
		Fix:       "In php.ini set  display_errors = Off  and  log_errors = On , then restart PHP-FPM or the web server. Check that no pool file, .htaccess, .user.ini or ini_set() call turns it on again, and correct the error itself from the log.",
		Verify:    "php -r \"echo ini_get('display_errors');\"  and check the FPM pool's php.ini or php_admin_value settings. Then open the home page and a page that does not exist: neither shows a file path.",
		Refs:      []check.Ref{refPHPIni, {Title: "PHP manual, Error Handling: Runtime Configuration (display_errors)", URL: "https://www.php.net/manual/en/errorfunc.configuration.php"}, {Title: "OWASP PHP Configuration Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/PHP_Configuration_Cheat_Sheet.html"}},
		Standards: check.Standards{CWE: []string{"CWE-209"}, OWASP: []string{"A02:2025", "A10:2025"}, ASVS: []string{"13.4.2", "16.5.1"}, WSTG: []string{"WSTG-ERRH-01"}, NIST: []string{"SI-11", "CM-6"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			var out []check.Result
			if m, ok := phpIni(ctx, s, "display_errors"); !ok {
				out = append(out, check.SkipR("php", "PHP command-line binary not found"))
			} else if v := m["display_errors"]; on(v) {
				out = append(out, check.FailR("php", "display_errors = "+v))
			} else {
				out = append(out, check.PassR("php", "display_errors = "+orOff(v)))
			}
			if d := discover(ctx, s); len(d.sites)+len(d.failed) == 0 {
				return out // no website is configured
			}
			return append(out, ForEachSite(ctx, s, func(st Site) check.Result {
				var hits []string
				if k := phpError(st.Home.Body); k != "" {
					hits = append(hits, "the home page shows a PHP "+k+" message with a file path and line number")
				}
				missing, ok := softBaseline(ctx, s, st)
				if k := phpError(missing.Body); ok && k != "" {
					hits = append(hits, "the answer for a missing page shows a PHP "+k+" message with a file path and line number")
				}
				switch {
				case len(hits) > 0:
					return check.FailR(st.Name, "PHP error messages are shown to visitors", hits...)
				case pageCut(st.Home) || pageCut(missing):
					return check.IncompleteR(st.Name, "No PHP error message was found in the first 64 KiB of the pages, which is all the scan reads; the rest was not assessed")
				}
				return check.PassR(st.Name, "No PHP error message on the home page or on a missing page")
			})...)
		},
	})
}
