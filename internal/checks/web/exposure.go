package web

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"sync"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// probe describes a fixed path to request and how to recognise a real hit.
// Three things keep sites that answer 200 with a page for every path
// ("soft 404") from raising findings: file probes require a response that is
// not HTML, content markers are anchored to the file's own format instead of
// loose words, and every hit is compared with the site's answer for a path
// that cannot exist (see softBaseline).
// headOnlyPaths are probes judged by status line and headers alone. They
// are requested with HEAD, so the body (for a heap dump, a copy of the
// application's memory) is never transferred to the scan.
var headOnlyPaths = map[string]bool{"/actuator/heapdump": true}

type probe struct {
	path   string
	marker func(sys.HTTPResponse) bool
}

// baselinePath is a fixed path no site has. Its response is the site's
// "not found" behaviour.
const baselinePath = "/openvapt-probe-404-x7q"

// bodyHas marks an HTML page (a status page, a directory listing, a login
// page of a named tool): HTTP 200 and one of the strings in the body. It is
// only for pages that are HTML by nature; files use fileHas.
func bodyHas(subs ...string) func(sys.HTTPResponse) bool {
	return func(r sys.HTTPResponse) bool {
		if r.Status != 200 {
			return false
		}
		for _, s := range subs {
			if strings.Contains(r.Body, s) {
				return true
			}
		}
		return false
	}
}

// fileHas marks a downloadable text file: HTTP 200, not an HTML page, and
// at least one of the anchored patterns matches. Patterns are compiled with
// (?m), so ^ and $ match at line boundaries.
func fileHas(patterns ...string) func(sys.HTTPResponse) bool {
	res := make([]*regexp.Regexp, len(patterns))
	for i, p := range patterns {
		res[i] = regexp.MustCompile("(?m)" + p)
	}
	return func(r sys.HTTPResponse) bool {
		if r.Status != 200 || HTML(r) {
			return false
		}
		for _, re := range res {
			if re.MatchString(r.Body) {
				return true
			}
		}
		return false
	}
}

// magicHit marks a binary file by the bytes it must start with.
func magicHit(prefixes ...string) func(sys.HTTPResponse) bool {
	return func(r sys.HTTPResponse) bool {
		if r.Status != 200 || HTML(r) {
			return false
		}
		for _, p := range prefixes {
			if strings.HasPrefix(r.Body, p) {
				return true
			}
		}
		return false
	}
}

// binaryHit: a 200 response that is not an HTML page, for archive and dump files.
func binaryHit(r sys.HTTPResponse) bool { return r.Status == 200 && !HTML(r) && len(r.Body) > 0 }

// Anchored content markers shared by several rules.
const (
	envLine = `^(export[ \t]+)?[A-Z_][A-Z0-9_]*=`
	sqlLine = `^[ \t]*(CREATE TABLE|INSERT INTO|DROP TABLE|LOCK TABLES)[ \t` + "`" + `"]`
	phpDef  = `^[ \t]*define\([ \t]*['"]DB_(PASSWORD|USER|NAME|HOST)['"]`
)

type baselineKey struct {
	s    sys.System
	site string
}

var baselineCache sync.Map // baselineKey -> baselineAnswer

type baselineAnswer struct {
	resp sys.HTTPResponse
	err  error
}

// softBaseline returns the site's response for baselinePath, fetched once
// per site and scan. ok is false when the request failed.
func softBaseline(ctx context.Context, s sys.System, st Site) (sys.HTTPResponse, bool) {
	r, err := baseline(ctx, s, st)
	return r, err == nil
}

func baseline(ctx context.Context, s sys.System, st Site) (sys.HTTPResponse, error) {
	k := baselineKey{sys.Base(s), st.Label()}
	if v, hit := baselineCache.Load(k); hit {
		a := v.(baselineAnswer)
		return a.resp, a.err
	}
	r, err := st.Get(ctx, s, baselinePath)
	if ctx.Err() == nil { // a stopped check says nothing about the site
		baselineCache.Store(k, baselineAnswer{r, err})
	}
	return r, err
}

// noAnswer reports whether a request failed in a way that leaves open what
// the site serves there. A server that closes the connection without a word
// (nginx: return 444) has refused the path.
func noAnswer(err error) bool {
	return err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, io.EOF)
}

const noAnswerMsg = "The site did not answer every request of this check, so it was not fully assessed"

// softHit reports whether a probe response says nothing about the probed
// path, because the site gives the same answer for a path that cannot
// exist: the same body, or a body the same marker also accepts.
func softHit(base sys.HTTPResponse, ok bool, p probe, resp sys.HTTPResponse) bool {
	if !ok || base.Status != 200 || p.path == "/" || p.path == baselinePath {
		return false
	}
	return resp.Body == base.Body || p.marker(base)
}

const cutBodyMsg = "The answer was longer than the 64 KiB the scan reads or broke off, and the part that was read does not decide"

// cutDetection closes the Detection texts of checks that look for a mark in
// an answer.
const cutDetection = " An answer without the mark that broke off, or that is longer than the 64 KiB the scan reads and could still hold it, makes the result Incomplete, and so does a request that gets no answer."

// cutBody reports a 200 answer that was not read to its end and whose kind
// does not already rule it out. The marks of an HTML page stand in its head,
// so an HTML page that is only longer than the cap is decided.
func cutBody(r sys.HTTPResponse) bool {
	return r.Status == 200 && r.Truncated && (!HTML(r) || len(r.Body) < maxPageBody)
}

// cutAnswer reports whether an answer without the mark of p may still hold
// it in the part that was not read. The answer for the path that cannot
// exist is judged as an error page, wherever the mark stands in it.
func cutAnswer(p probe, r sys.HTTPResponse) bool {
	return cutBody(r) || p.path == baselinePath && r.Status >= 400 && r.Truncated
}

// localOnlyNote is the evidence line of a loopback hit that the
// configuration read does not limit to loopback clients.
const localOnlyNote = "the web server configuration that could be read does not limit this path to local clients in every server block or virtual host on this port (see the Detection text of this check for what counts); the scan requests from 127.0.0.1, so confirm from another machine"

// localOnlyRule states, for Detection texts, what passes.
const localOnlyRule = "nginx: in every server block that listens on the site's port, whatever its address or name, the location that takes the path has allow lines with loopback addresses only, followed by deny all, with no satisfy any, rewrite, return, error_page for 403, set_real_ip_from or real_ip_header, and an exact (=) location does not leave the paths beneath it to a location that is open; Apache: every virtual host on that port is covered by a <Location> for the path, in the main configuration or in the virtual host itself, with Require local or loopback-only Require ip values, no wider grant, and no mod_remoteip directive, macro or ErrorDocument for 403"

// localOnlyLimits is the closing part of those Detection texts.
const localOnlyLimits = "Anything that cannot be decided counts as not limited, and the check fails: a regular expression location, a conditional block, a server block on the port without the restriction, or an include that was not followed. The check cannot see a proxy, load balancer or tunnel in front of the web server that makes every client look local, and it does not read .htaccess files, so a Pass here still needs the confirmation from another machine."

type exposureRule struct {
	id, title, summary, rationale, detection, fix, verify string
	sev                                                   check.Severity
	cat                                                   check.Category // empty for legacy rows (set in check.legacy)
	effort                                                check.Effort
	cvss                                                  string
	refs                                                  []check.Ref
	std                                                   check.Standards
	probes                                                []probe
	// localOnly marks rules where a loopback hit passes when the site's own
	// configuration limits every path that answered to loopback clients
	// (see siteLocalOnly).
	localOnly bool
}

var exposureRules = []exposureRule{
	{
		id: "WEB-EXP-001", title: "Git Repository Exposed on the Website", sev: check.High,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		summary:   "Checks whether the .git folder can be downloaded from each site.",
		rationale: "An exposed .git folder lets anyone rebuild the full source code and history, often including passwords, API keys and database credentials committed by mistake.",
		detection: "Requests /.git/HEAD and /.git/config. A 200 response that is not an HTML page and starts with 'ref: refs/' or a commit hash (HEAD), or has a line that is exactly '[core]' (config), confirms exposure. A site that returns the same page for a path that cannot exist is not reported.",
		fix:       "Block dot-folders in the web server (Apache: RedirectMatch 404 /\\.git ; nginx: location ~ /\\.(?!well-known) { deny all; }) and deploy without the .git folder in the web root. Rotate any secret that was ever committed.",
		verify:    "curl -s -o /dev/null -w '%{http_code}' https://<site>/.git/HEAD  should print 403 or 404.",
		refs:      []check.Ref{{Title: "OWASP WSTG, Review Old Backup and Unreferenced Files (WSTG-CONF-04)", URL: "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information/"}},
		std:       check.Standards{CWE: []string{"CWE-527", "CWE-538"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.1"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"CM-7", "SC-28"}},
		probes:    []probe{{"/.git/HEAD", fileHas(`\Aref: refs/`, `\A[0-9a-f]{40}\s*\z`)}, {"/.git/config", fileHas(`^\[core\][ \t]*\r?$`)}},
	},
	{
		id: "WEB-EXP-002", title: "Environment or Secrets File Exposed", sev: check.Critical,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		summary:   "Checks whether .env and similar configuration files can be downloaded.",
		rationale: "Framework .env files hold database passwords, mail credentials, encryption keys and API tokens. Downloading one usually means full compromise of the application and its data.",
		detection: "Requests /.env, /.env.production, /config.php.bak and /wp-config.php.bak. A 200 response that is not an HTML page and has lines in the file's own format confirms exposure: KEY=value lines starting at the beginning of a line for .env files, a define('DB_...') line for wp-config.php.bak, and a PHP opening tag at the very start for config.php.bak (PHP source sent as text instead of being run). A site that returns the same page for a path that cannot exist is not reported. File contents never reach the report.",
		fix:       "Move secrets out of the web root, block dot-files at the web server, delete backup copies, then rotate every secret in the file because it must be treated as leaked.",
		verify:    "curl -s -o /dev/null -w '%{http_code}' https://<site>/.env  should print 403 or 404.",
		refs:      []check.Ref{{Title: "OWASP Secrets Management Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"}},
		std:       check.Standards{CWE: []string{"CWE-538", "CWE-260"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.7"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"CM-7", "SC-28"}},
		probes: []probe{{"/.env", fileHas(envLine)}, {"/.env.production", fileHas(envLine)},
			{"/wp-config.php.bak", fileHas(phpDef)}, {"/config.php.bak", fileHas(`\A\s*<\?php`)}},
	},
	{
		id: "WEB-EXP-003", title: "PHP Information Page Exposed", sev: check.Medium,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		summary:   "Checks for phpinfo() pages left on the site.",
		rationale: "phpinfo() reveals PHP and module versions, file paths, environment variables and sometimes credentials, giving attackers a detailed map of the server.",
		detection: "Requests /phpinfo.php, /info.php, /php_info.php and /test.php; a 200 response containing the 'PHP Version' heading of phpinfo() confirms it.",
		fix:       "Delete the file. Never leave diagnostic pages on a production server.",
		verify:    "curl -s -o /dev/null -w '%{http_code}' https://<site>/phpinfo.php  should print 404.",
		refs:      []check.Ref{{Title: "PHP manual, phpinfo()", URL: "https://www.php.net/manual/en/function.phpinfo.php"}},
		std:       check.Standards{CWE: []string{"CWE-497"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.2"}, NIST: []string{"CM-7", "SI-11"}},
		probes: []probe{{"/phpinfo.php", bodyHas("<title>PHP ", "phpinfo()")}, {"/info.php", bodyHas("<title>PHP ", "phpinfo()")},
			{"/php_info.php", bodyHas("<title>PHP ", "phpinfo()")}, {"/test.php", bodyHas("<title>PHP ", "phpinfo()")}},
	},
	{
		id: "WEB-EXP-004", title: "Backup or Database Dump Files Downloadable", sev: check.High,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		summary:   "Checks for common backup archives and SQL dumps left in the web root.",
		rationale: "Backups contain the whole site and often the whole database, including customer data and password hashes.",
		detection: "Requests a short fixed list of common names (backup.zip, backup.tar.gz, site.zip, db.sql, dump.sql, database.sql). For the archives, a 200 response that is not an HTML page is reported; for the SQL files, the response must also have a line that starts with an SQL statement such as CREATE TABLE or INSERT INTO. A site that returns the same content for a path that cannot exist is not reported. Only the first 64 KiB are read.",
		fix:       "Move backups outside the web root (for example /home/<user>/deploy-backups/ with mode 700), delete the exposed copies and treat their contents as leaked.",
		verify:    "curl -s -o /dev/null -w '%{http_code}' https://<site>/backup.zip  should print 404.",
		refs:      []check.Ref{{Title: "OWASP WSTG-CONF-04, Review Old Backup and Unreferenced Files", URL: "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information/"}},
		std:       check.Standards{CWE: []string{"CWE-530"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.7"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"CM-7", "SC-28"}},
		probes: []probe{{"/backup.zip", binaryHit}, {"/backup.tar.gz", binaryHit}, {"/site.zip", binaryHit},
			{"/db.sql", fileHas(sqlLine)}, {"/dump.sql", fileHas(sqlLine)}, {"/database.sql", fileHas(sqlLine)}},
	},
	{
		id: "WEB-EXP-005", title: "Directory Listing Enabled", sev: check.Medium,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		summary:   "Checks whether the web server lists folder contents when there is no index page.",
		rationale: "Directory listings reveal every file in a folder, including backups, uploads and scripts never meant to be linked.",
		detection: "Requests /, /uploads/, /images/, /files/, /backup/ and /wp-content/uploads/ and looks for the auto-index page markers of Apache ('Index of /'), nginx and LiteSpeed.",
		fix:       "Apache: Options -Indexes . nginx: autoindex off; (the default). Add an empty index.html to folders that must stay browsable-free.",
		verify:    "curl -s https://<site>/uploads/ | grep -i 'index of'  should print nothing.",
		refs:      []check.Ref{{Title: "Apache HTTP Server, Options directive", URL: "https://httpd.apache.org/docs/2.4/mod/core.html#options"}},
		std:       check.Standards{CWE: []string{"CWE-548"}, OWASP: []string{"A01:2025", "A02:2025"}, ASVS: []string{"13.4.3"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"CM-7", "AC-3"}},
		probes: []probe{{"/", bodyHas("<title>Index of /")}, {"/uploads/", bodyHas("<title>Index of /")}, {"/images/", bodyHas("<title>Index of /")},
			{"/files/", bodyHas("<title>Index of /")}, {"/backup/", bodyHas("<title>Index of /")}, {"/wp-content/uploads/", bodyHas("<title>Index of /")}},
	},
	{
		id: "WEB-EXP-006", title: "Web Server Status Page Exposed", sev: check.Medium,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		summary:   "Checks whether Apache server-status/server-info or nginx stub_status are reachable for each site.",
		rationale: "Status pages show live requests (including URLs with tokens), client IPs, virtual hosts and modules.",
		detection: "Requests /server-status, /server-info and /nginx_status for each site through 127.0.0.1. Because the scan itself comes from 127.0.0.1, a page that answers is checked against the web server configuration: the check passes, with the restriction noted (confirm from another machine), only when the configuration it could read limits the page to local clients on every server block for that port (" + localOnlyRule + "). " + localOnlyLimits,
		fix:       "Best: do not serve the status page on the public site at all. Remove the module if unused, or put the page on a separate listener bound to loopback (nginx: server { listen 127.0.0.1:8080; location = /nginx_status { stub_status; } }; Apache: Listen 127.0.0.1:8080 with <VirtualHost 127.0.0.1:8080> holding <Location /server-status> SetHandler server-status </Location>). Otherwise limit it to local clients in every server block or virtual host on the port: location /nginx_status { stub_status; allow 127.0.0.1; deny all; } (nginx; an exact location = /nginx_status passes only when no other location hands the paths beneath it to a backend), or <Location /server-status> Require local </Location> in the main configuration (Apache).",
		verify:    "From another machine: curl -s -o /dev/null -w '%{http_code}' https://<site>/server-status  should print 403 or 404.",
		refs:      []check.Ref{{Title: "Apache HTTP Server, mod_status", URL: "https://httpd.apache.org/docs/2.4/mod/mod_status.html"}},
		std:       check.Standards{CWE: []string{"CWE-497"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.5"}, NIST: []string{"CM-7", "SI-11"}},
		probes: []probe{{"/server-status", bodyHas("Apache Server Status")}, {"/server-info", bodyHas("Apache Server Information")},
			{"/nginx_status", bodyHas("Active connections:")}},
		localOnly: true,
	},
}

func init() {
	for _, r := range exposureRules {
		registerExposure(r)
	}
}

// registerExposure turns one exposure rule into a registered check.
func registerExposure(r exposureRule) { check.Register(exposureCheck(r)) }

// exposureCheck builds the check for one exposure rule. Files that define
// their own rules call check.Register(exposureCheck(r)) themselves, so the
// registry records the file the rule lives in.
func exposureCheck(r exposureRule) *check.Check {
	{
		return &check.Check{
			ID: r.id, Title: r.title, Domain: check.DomainWeb, Severity: r.sev, Category: r.cat, Effort: r.effort, CVSS: r.cvss,
			Summary: r.summary, Rationale: r.rationale, Detection: r.detection + cutDetection, Fix: r.fix, Verify: r.verify,
			Refs: r.refs, Standards: r.std,
			Run: func(ctx context.Context, s sys.System) []check.Result {
				return ForEachSite(ctx, s, func(st Site) check.Result {
					var hits, paths, cut, silent []string
					for _, p := range r.probes {
						fetch := st.Get
						if headOnlyPaths[p.path] {
							fetch = st.Head
						}
						if p.path == baselinePath { // the one answer every check shares
							fetch = func(ctx context.Context, s sys.System, _ string) (sys.HTTPResponse, error) {
								return baseline(ctx, s, st)
							}
						}
						resp, err := fetch(ctx, s, p.path)
						if err != nil {
							if noAnswer(err) {
								silent = append(silent, p.path+": no answer")
							}
							continue
						}
						if !p.marker(resp) {
							if base, ok := softBaseline(ctx, s, st); cutAnswer(p, resp) && !(ok && p.path != baselinePath && base.Status == 200 && resp.Body == base.Body) {
								cut = append(cut, p.path+" (HTTP "+itoa(resp.Status)+")")
							}
							continue
						}
						if base, ok := softBaseline(ctx, s, st); softHit(base, ok, p, resp) {
							continue // the site answers the same for a path that cannot exist
						}
						hits = append(hits, p.path+" (HTTP "+itoa(resp.Status)+")")
						paths = append(paths, p.path)
					}
					if len(hits) > 0 {
						if r.localOnly {
							var ev []string
							for _, p := range paths {
								e, ok := siteLocalOnly(ctx, s, st, p)
								if !ok {
									ev = nil
									break
								}
								ev = append(ev, "restriction: "+e)
							}
							if ev != nil {
								return check.PassR(st.Name, "The page answers from 127.0.0.1 but the configuration restricts it to local clients; confirm from another machine", append(hits, ev...)...)
							}
							hits = append(hits, localOnlyNote)
						}
						return check.FailR(st.Name, "Exposed: "+strings.Join(hits, ", "), hits...)
					}
					if len(cut) > 0 {
						return check.IncompleteR(st.Name, cutBodyMsg, append(cut, silent...)...)
					}
					if len(silent) > 0 {
						return check.IncompleteR(st.Name, noAnswerMsg, silent...)
					}
					return check.PassR(st.Name, "Not exposed")
				})
			},
		}
	}
}
