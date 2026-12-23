package web

import (
	"context"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// phpForm is one way an error message is written into a page: the kind, a
// message, an absolute file path and a line number. head matches up to the
// message and tail from the path on, so a message of any length fits between
// them. All parts must be there; the words alone prove nothing.
type phpForm struct{ head, tail *regexp.Regexp }

const (
	phpKinds = `((?:(?:Recoverable |Catchable )?[Ff]atal|Parse|Unknown) error|Warning|Notice|Deprecated|Strict [Ss]tandards)`
	phpPath  = `(?:/|[A-Za-z]:\\)[^<>\n]{1,400}`
	// maxPHPMessage bounds the distance between head and tail. An uncaught
	// exception prints its stack trace there.
	maxPHPMessage = 16 << 10
)

var phpForms = []phpForm{
	// PHP with html_errors on: kind, path and line number in bold.
	{regexp.MustCompile(`<b>` + phpKinds + `</b>: `), regexp.MustCompile(` in <b>` + phpPath + `</b> on line <b>\d+</b>`)},
	// The table Xdebug prints instead; the path can be a link.
	{regexp.MustCompile(`\( ! \)</span> ` + phpKinds + `: `), regexp.MustCompile(` in (?:<a [^<>]{1,1000}>)?` + phpPath + `(?:</a>)? on line <i>\d+</i>`)},
	// Both with html_errors off, at the start of a line.
	{regexp.MustCompile(`(?m)^(?:PHP )?` + phpKinds + `: `), regexp.MustCompile(` in ` + phpPath + ` on line \d+`)},
}

// phpError returns the kind of PHP error message shown in body, or "". A
// message inside pre, code or textarea, or inside a comment, is text about
// an error, not one PHP printed.
func phpError(body string) string {
	for _, f := range phpForms {
		heads := f.head.FindAllStringSubmatchIndex(body, 200)
		for i, m := range heads {
			// The message ends before the next one begins.
			end := min(len(body), m[1]+maxPHPMessage)
			if i+1 < len(heads) {
				end = min(end, heads[i+1][0])
			}
			// The message may be empty, so the space before "in" can be the
			// one after the colon.
			if f.tail.MatchString(body[m[1]-1:end]) && !quotedAt(body[:m[0]]) {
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
		Detection: "Asks the PHP command-line binary for ini_get('display_errors') (the only PHP code OpenVAPT may run). Web PHP-FPM pools can use a different php.ini, so it also looks at two pages of each site that the scan already requests: the home page and the answer for a path that cannot exist. Fails when a page holds a PHP error message with all three of its parts: the kind (such as Warning or Fatal error), an absolute file path and a line number. The formats of PHP itself, with and without html_errors, and of the Xdebug extension are known; a message longer than 16 KiB is not matched. Messages inside pre, code, textarea, script or a comment are ignored. The evidence names the page and the kind of message, never its text or path. The scan reads at most 64 KiB of a page, so a longer page without a hit is Incomplete, and so is a site whose answer for the missing path could not be fetched or broke off.",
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
				case !ok:
					return check.IncompleteR(st.Name, "The home page shows no PHP error message in the part that was read, but the answer for a missing page could not be fetched")
				case st.Home.Truncated || missing.Truncated:
					return check.IncompleteR(st.Name, "No PHP error message was found in the part of the pages the scan read; a page is longer than 64 KiB, or the answer broke off")
				}
				return check.PassR(st.Name, "No PHP error message on the home page or on a missing page")
			})...)
		},
	})
}
