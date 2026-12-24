package web

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// Sensitive file name patterns that should never sit inside a web root.
var sensitiveNames = []struct{ pattern, why string }{
	{".env", "environment secrets"}, {".env.*", "environment secrets"}, {"*.sql", "database dump"}, {"*.sql.gz", "database dump"},
	{"*.bak", "backup copy"}, {"*.old", "backup copy"}, {"*.orig", "backup copy"}, {"*~", "editor backup"},
	{"*.swp", "editor swap file"}, {"backup*.zip", "backup archive"}, {"backup*.tar.gz", "backup archive"}, {"backup*.tgz", "backup archive"},
	{"*dump*.tar.gz", "database dump archive"}, {"*dump*.tgz", "database dump archive"}, {"*dump*.zip", "database dump archive"},
	{"id_rsa", "SSH private key"}, {"id_ed25519", "SSH private key"}, {"id_ecdsa", "SSH private key"},
	{"*key*.pem", "private key"}, {"*priv*.pem", "private key"}, {"*.key", "private key"}, {"*.p12", "key store"}, {"*.pfx", "key store"}, {"wp-config.php.*", "WordPress config copy"},
	{"wp-config.php_*", "WordPress config copy"}, {"wp-config.php-*", "WordPress config copy"}, {"wp-config*.txt", "WordPress config copy"},
	{".netrc", "saved logins"}, {".git-credentials", "saved Git logins"}, {".pypirc", "package registry login"},
	{"terraform.tfstate", "Terraform state, which can hold secrets"}, {"terraform.tfstate.*", "Terraform state, which can hold secrets"},
	{"sftp.json", "SFTP settings of an editor, often with a password"},
}

// topNames are ordinary names deeper in a site (a translation file called
// auth.json, a class called installer.php) but not in its top folder, so
// they are matched there only and rated as review items by WEB-DOC-003.
var topNames = []struct{ pattern, why string }{
	{"auth.json", "Composer registry logins; confirm it holds none"}, {"credentials.json", "may hold a service login; confirm it is meant to be public"},
	{"installer.php", "installer left after a site was moved"}, {"installer-backup.php", "installer left after a site was moved"},
	{"*_installer-backup.php", "installer left after a site was moved"},
}

// reviewTop is review for a file directly inside a document root.
func reviewTop(name string) (string, bool) {
	for _, s := range topNames {
		if ok, _ := filepath.Match(s.pattern, name); ok {
			return s.why, true
		}
	}
	return review(name)
}

// reviewNames are files that are often legitimate inside a web root (a
// published certificate chain, a downloadable release archive) but deserve a
// look, because the same names also carry private keys and site backups.
// They are rated Medium by WEB-DOC-003, not High by WEB-DOC-001 (C-09).
var reviewNames = []struct{ pattern, why string }{
	{"*.pem", "certificate or key material; confirm it holds no private key"}, {"*.crt", "certificate; confirm the key is not beside it"},
	{"*.tar.gz", "archive; confirm it is a published download, not a site backup"}, {"*.tgz", "archive; confirm it is a published download, not a site backup"},
	{".npmrc", "npm settings; confirm it holds no registry token"},
	{"*.tar", "archive; confirm it is a published download, not a site backup"}, {"*.7z", "archive; confirm it is a published download, not a site backup"},
}

// downloadFolder reports a path under a folder whose purpose is publishing
// files, where archives are expected.
func downloadFolder(path string) bool {
	l := strings.ToLower(path)
	for _, d := range []string{"/download/", "/downloads/", "/releases/", "/dist/", "/.well-known/"} {
		if strings.Contains(l, d) {
			return true
		}
	}
	return false
}

func review(name string) (string, bool) {
	if _, hi := sensitive(name); hi {
		return "", false
	}
	for _, s := range reviewNames {
		if ok, _ := filepath.Match(s.pattern, name); ok {
			return s.why, true
		}
	}
	return "", false
}

func sensitive(name string) (string, bool) {
	for _, s := range sensitiveNames {
		if ok, _ := filepath.Match(s.pattern, name); ok {
			return s.why, true
		}
	}
	return "", false
}

// shownFiles counts matching files and keeps the first 30 for the report.
type shownFiles struct {
	n     int
	lines []string
}

func (l *shownFiles) add(line string) {
	if l.n++; l.n <= 30 {
		l.lines = append(l.lines, line)
	}
}

func (l shownFiles) evidence() []string {
	own := l.lines[:len(l.lines):len(l.lines)] // appending never writes into the shared list
	if l.n > len(own) {
		return append(own, fmt.Sprintf("... and %d more", l.n-len(own)))
	}
	return own
}

// rootFiles is what one walk of a document root found for the three
// document root checks. The file list itself is not kept: on a shared host
// it would hold millions of paths.
type rootFiles struct {
	root                                string
	files                               int
	unreadable, linked, complete        bool
	secrets, review, expected, writable shownFiles
}

type rootScan struct {
	turn chan struct{}        // held by the check that is walking
	done map[string]rootFiles // finished roots, by path
}

var rootScans sync.Map // sys.System -> *rootScan, for the duration of one scan

// webRoots walks each document root once per scan, whichever document root
// check asks first. A check that runs out of time leaves the finished roots
// for the next one, which carries on from there.
func webRoots(ctx context.Context, s sys.System, roots []string) []rootFiles {
	s = sys.Base(s)
	v, _ := rootScans.LoadOrStore(s, &rootScan{turn: make(chan struct{}, 1), done: map[string]rootFiles{}})
	sc := v.(*rootScan)
	select {
	case sc.turn <- struct{}{}:
		defer func() { <-sc.turn }()
	case <-ctx.Done():
		return nil
	}
	var out []rootFiles
	for _, root := range roots {
		if r, ok := sc.done[root]; ok {
			out = append(out, r)
			continue
		}
		w, err := s.Walk(ctx, root, 50000)
		if ctx.Err() != nil {
			return nil // the engine reports the timeout
		}
		r := rootFiles{root: root, files: len(w.Files), unreadable: err != nil && len(w.Files) == 0, complete: w.Complete, linked: w.Linked}
		for _, f := range w.Files {
			name, judge := filepath.Base(f.Path), review
			if filepath.Dir(f.Path) == filepath.Clean(root) {
				judge = reviewTop
			}
			if why, ok := sensitive(name); ok {
				r.secrets.add(f.Path + " (" + why + ")")
			} else if why, ok := judge(name); ok && downloadFolder(f.Path) {
				r.expected.add(f.Path + " (in a download folder, expected)")
			} else if ok {
				r.review.add(f.Path + " (" + why + ")")
			}
			if f.Mode.Perm()&0o002 != 0 {
				r.writable.add(fmt.Sprintf("%04o %s", f.Mode.Perm(), f.Path))
			}
		}
		sc.done[root] = r
		out = append(out, r)
	}
	return out
}

// forEachRoot judges every readable document root with fn.
func forEachRoot(fn func(rootFiles) check.Result) func(context.Context, sys.System) []check.Result {
	return func(ctx context.Context, s sys.System) []check.Result {
		roots := collect.DocRoots(ctx, s)
		if len(roots) == 0 {
			return withUnread([]check.Result{check.SkipR("web roots", "No document roots found in the local web server configuration")}, rootGaps(ctx, s))
		}
		var out []check.Result
		for _, r := range webRoots(ctx, s, roots) {
			switch {
			case r.linked:
				out = append(out, check.IncompleteR(r.root, "The web root is a symbolic link, which this check does not follow, so its files were not checked"))
			case r.unreadable:
				out = append(out, check.IncompleteR(r.root, "The web root could not be read, so its files were not checked"))
			default:
				out = append(out, fn(r))
			}
		}
		return append(out, rootGaps(ctx, s)...)
	}
}

// rootGaps reports the document roots a check cannot know or did not look at:
// those in configuration files that could not be read, and those over the
// limit of one check.
func rootGaps(ctx context.Context, s sys.System) []check.Result {
	var out []check.Result
	for _, g := range append(slices.Clone(collect.WebGaps(s)), collect.DocRootGap(ctx, s)) {
		if g != "" {
			out = append(out, check.IncompleteR("web server configuration", g))
		}
	}
	return out
}

func init() {
	check.Register(&check.Check{
		ID: "WEB-DOC-001", Title: "Secrets or Backups Stored Inside a Web Root", Domain: check.DomainWeb,
		Severity: check.High, Category: check.CatExposure, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "Looks on disk inside each web document root for environment files, saved logins, infrastructure state, database dumps, backups, archives and private keys.",
		Rationale: "Anything inside a document root may be downloadable, now or after a configuration change. Dumps, backups and keys there are a leading cause of data breaches; finding them on disk catches files the URL checks cannot guess.",
		Detection: "Reads document roots from the local Apache, nginx and LiteSpeed configuration, walks each one (metadata only, up to 50000 files, symlinks not followed) and matches file names such as .env, *.sql, *.bak, backup*.tar.gz, id_rsa, *key*.pem, *.key, copies of wp-config.php, .netrc, .git-credentials, .pypirc, terraform.tfstate and sftp.json. The finding is that the file is stored there; whether it can be downloaded is not tested. File contents are never read. Plain archives and certificates (*.tar.gz, *.pem) are reviewed separately at Medium by WEB-DOC-003, because they are often published on purpose.",
		Fix:       "Move each listed file outside the document root (for example to a 700 folder in the account's home), delete what is not needed, and rotate any secret or key that was exposed. Keep backups in a dedicated location outside every web root.",
		Verify:    "Re-run this check; no files should be listed.",
		Refs: []check.Ref{refWSTGConf04, {Title: "OWASP Secrets Management Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"},
			{Title: "Git documentation, git-credential-store", URL: "https://git-scm.com/docs/git-credential-store"}, {Title: "HashiCorp, Manage Sensitive Data in Terraform", URL: "https://developer.hashicorp.com/terraform/language/manage-sensitive-data"}},
		Standards: check.Standards{CWE: []string{"CWE-530", "CWE-538", "CWE-312"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.7"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"SC-28", "CM-6"}},
		Run: forEachRoot(func(r rootFiles) check.Result {
			switch {
			case r.secrets.n > 0:
				return check.FailR(r.root, fmt.Sprintf("%d sensitive file(s) inside the web root", r.secrets.n), r.secrets.evidence()...)
			case !r.complete:
				return check.IncompleteR(r.root, "Web root could not be fully walked")
			}
			return check.PassR(r.root, fmt.Sprintf("No sensitive files among %d checked", r.files))
		}),
	})

	check.Register(&check.Check{
		ID: "WEB-DOC-003", Title: "Archives, Certificates or Leftover Files Inside a Web Root", Domain: check.DomainWeb,
		Severity: check.Medium, Category: check.CatExposure, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Summary:   "Lists archives (*.tar.gz, *.tgz, *.tar, *.7z), certificate files (*.pem, *.crt), package registry settings and leftover installers inside each web document root for review, outside download folders.",
		Rationale: "A tarball inside a web root is often a site or database backup left after a migration, and a .pem file sometimes carries the private key next to the certificate. Both are downloadable by anyone who guesses the name. But download sites publish archives on purpose and public certificates are harmless, so this is a Medium review item, not a High finding. The same holds for .npmrc, auth.json and credentials.json, which hold a login on some sites and harmless settings on others. An installer left after a site was moved can let a stranger set the site up again; CVE-2018-17207 in a WordPress migration plugin was used that way. Names that clearly mean backup, dump or key are rated High by WEB-DOC-001.",
		Detection: "Walks each document root (metadata only, up to 50000 files, symlinks not followed) and lists files matching the archive and certificate patterns, and .npmrc, that WEB-DOC-001 does not already rate High. In the top folder of the document root only, it also lists auth.json, credentials.json, installer.php, installer-backup.php and *_installer-backup.php; deeper in a site these are common names for translations and classes. The finding is that the file is stored there; whether it can be downloaded is not tested. Files under /download/, /downloads/, /releases/, /dist/ or /.well-known/ are noted as expected publications and do not fail. File contents are never read.",
		Fix:       "Confirm each file is meant to be public. Move backups, login files and anything holding a private key outside the document root, delete installers once the site runs, rotate any key or login that was reachable, and keep published downloads in a dedicated folder such as /downloads/.",
		Verify:    "Re-run this check; only files you have confirmed as intended downloads should remain, in a download folder.",
		Refs: []check.Ref{refWSTGConf04, {Title: "OWASP Secrets Management Cheat Sheet", URL: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"},
			{Title: "Composer, Authentication for Private Packages (auth.json)", URL: "https://getcomposer.org/doc/articles/authentication-for-private-packages.md"}, {Title: "npm Docs, npmrc", URL: "https://docs.npmjs.com/cli/v11/configuring-npm/npmrc/"}, {Title: "CVE-2018-17207", URL: "https://www.cve.org/CVERecord?id=CVE-2018-17207"}},
		Standards: check.Standards{CWE: []string{"CWE-538", "CWE-552"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.7"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"SC-28", "CM-6"}},
		Run: forEachRoot(func(r rootFiles) check.Result {
			switch {
			case r.review.n > 0:
				return check.FailR(r.root, fmt.Sprintf("%d file(s) inside the web root to review", r.review.n), append(r.review.evidence(), r.expected.evidence()...)...)
			case !r.complete:
				return check.IncompleteR(r.root, "Web root could not be fully walked")
			}
			return check.PassR(r.root, fmt.Sprintf("No archives, certificates or leftover files to review among %d files", r.files), r.expected.evidence()...)
		}),
	})

	check.Register(&check.Check{
		ID: "WEB-DOC-002", Title: "Web Root Files Writable by Other Users", Domain: check.DomainWeb,
		Severity: check.High, Category: check.CatAccess, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
		Summary:   "Looks for world-writable files inside web document roots.",
		Rationale: "A world-writable PHP or HTML file lets any local user, or any other compromised site on the same server, plant a web shell or inject malware into pages served to visitors.",
		Detection: "Walks each document root (metadata only, up to 50000 files, symlinks not followed) and lists regular files with the 'other write' permission bit.",
		Fix:       "chmod o-w <file> for each listed file (find <docroot> -type f -perm -0002 -exec chmod o-w {} +). Use 644 for files and 755 for folders, owned by the site account, and grant the web server write access only to upload folders.",
		Verify:    "find <docroot> -type f -perm -0002  should print nothing.",
		Refs:      []check.Ref{{Title: "OWASP WSTG-CONF-09, Test File Permission", URL: "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/09-Test_File_Permission/"}},
		Standards: check.Standards{CWE: []string{"CWE-732"}, OWASP: []string{"A02:2025"}, WSTG: []string{"WSTG-CONF-09"}, NIST: []string{"AC-3", "AC-6"}},
		Run: forEachRoot(func(r rootFiles) check.Result {
			switch {
			case r.writable.n > 0:
				return check.FailR(r.root, fmt.Sprintf("%d world-writable file(s) in the web root", r.writable.n), r.writable.evidence()...)
			case !r.complete:
				return check.IncompleteR(r.root, "Web root could not be fully walked")
			}
			return check.PassR(r.root, "No world-writable files")
		}),
	})

	check.Register(&check.Check{
		ID: "WEB-COR-001", Title: "Cross-Origin Resource Sharing Allows Any Origin With Credentials", Domain: check.DomainWeb,
		Severity: check.Medium, Category: check.CatWebApp, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
		Summary:   "Checks the home page's CORS headers, its answer to one request from an unknown origin, and the web server configuration, for a policy that lets any origin read responses with credentials.",
		Rationale: "A permissive CORS policy can let any website read responses on behalf of a logged-in visitor, exposing personal data and tokens.",
		Detection: "Reads Access-Control-Allow-Origin and Access-Control-Allow-Credentials on each site's home page, and looks in the nginx and Apache configuration for a block that sets Access-Control-Allow-Origin to * together with Access-Control-Allow-Credentials true. '*' with credentials true, or 'null', fails. It then requests the home page once more with one fixed request header, Origin: https://openvapt-cors-probe.invalid (a reserved name that can never be a real site), and fails when the response copies that origin into Access-Control-Allow-Origin together with Access-Control-Allow-Credentials true. Reflection without credentials is reported as a note on a Pass, because it exposes only what an anonymous visitor can already read. Only the home page is probed with that one origin; other paths, the null origin, and allow-lists matched by prefix or suffix need a manual test. A failed probe request is Incomplete.",
		Fix:       "Return Access-Control-Allow-Origin only for an explicit allow-list of trusted origins, never '*' or 'null' together with credentials, and add Vary: Origin.",
		Verify:    "curl -sI -H 'Origin: https://other.example' https://<site>/ | grep -i access-control  should not echo that origin back.",
		Refs:      []check.Ref{{Title: "OWASP WSTG-CLNT-07, Testing Cross Origin Resource Sharing", URL: "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing/"}, refMDN("Access-Control-Allow-Origin"), {Title: "WHATWG Fetch Standard, CORS protocol", URL: "https://fetch.spec.whatwg.org/#http-cors-protocol"}},
		Standards: check.Standards{CWE: []string{"CWE-942"}, OWASP: []string{"A02:2025", "A01:2025"}, ASVS: []string{"3.4.2"}, WSTG: []string{"WSTG-CLNT-07"}, NIST: []string{"AC-4", "CM-6"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			static := staticCORSWildcard(ctx, s)
			out := ForEachSite(ctx, s, func(st Site) check.Result {
				o := strings.TrimSpace(st.Home.Header.Get("Access-Control-Allow-Origin"))
				cred := strings.EqualFold(strings.TrimSpace(st.Home.Header.Get("Access-Control-Allow-Credentials")), "true")
				switch {
				case o == "null" || (o == "*" && cred):
					return check.FailR(st.Name, "Permissive CORS policy", "Access-Control-Allow-Origin: "+o, fmt.Sprintf("Access-Control-Allow-Credentials: %v", cred))
				}
				// One request with the fixed probe origin: does the site
				// copy an origin it cannot know into its answer?
				pr, err := st.GetWithProbeOrigin(ctx, s, "/")
				if err != nil {
					return check.IncompleteR(st.Name, "The home page did not answer the request that carries the probe Origin header, so origin reflection was not assessed", err.Error())
				}
				po := strings.TrimSpace(pr.Header.Get("Access-Control-Allow-Origin"))
				pcred := strings.EqualFold(strings.TrimSpace(pr.Header.Get("Access-Control-Allow-Credentials")), "true")
				sent := "request header Origin: " + sys.ProbeOrigin
				switch {
				case strings.EqualFold(po, sys.ProbeOrigin) && pcred:
					return check.FailR(st.Name, "Home page reflects an unknown origin and allows credentials", sent, "Access-Control-Allow-Origin: "+po, "Access-Control-Allow-Credentials: true")
				case po == "null" || (po == "*" && pcred):
					return check.FailR(st.Name, "Permissive CORS policy in answer to an unknown origin", sent, "Access-Control-Allow-Origin: "+po, fmt.Sprintf("Access-Control-Allow-Credentials: %v", pcred))
				case strings.EqualFold(po, sys.ProbeOrigin):
					return check.PassR(st.Name, "Home page reflects an unknown origin without credentials, which exposes only what an anonymous visitor can already read", sent, "Access-Control-Allow-Origin: "+po)
				case po == "*" || o == "*":
					return check.PassR(st.Name, "Home page allows any origin without credentials, which exposes only what an anonymous visitor can already read", sent, "Access-Control-Allow-Origin: *")
				case po != "":
					return check.PassR(st.Name, "Home page names a fixed allowed origin and did not reflect the probe origin", sent, "Access-Control-Allow-Origin: "+po)
				}
				return check.PassR(st.Name, "Home page grants no cross-origin access to the probe origin", sent)
			})
			if len(static) > 0 {
				out = append(out, check.FailR("web server configuration", "Configuration sets Access-Control-Allow-Origin * together with Access-Control-Allow-Credentials true", static...))
			}
			return out
		},
	})

	check.Register(&check.Check{
		ID: "WEB-SEC-001", Title: "No security.txt Contact File", Domain: check.DomainWeb,
		Severity: check.Info, Category: check.CatWebApp, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		Summary:   "Checks whether each site publishes /.well-known/security.txt (RFC 9116).",
		Rationale: "security.txt tells researchers how to report a vulnerability. Without it, reports may go unheard or be disclosed publicly instead.",
		Detection: "Requests /.well-known/security.txt and looks for a line that starts with Contact: in a response that is not an HTML page and differs from the site's answer for a path that cannot exist. This is informational and does not affect the risk summary." + cutDetection,
		Fix:       "Publish /.well-known/security.txt with at least Contact: and Expires: fields (see securitytxt.org).",
		Verify:    "curl -s https://<site>/.well-known/security.txt",
		Refs:      []check.Ref{{Title: "RFC 9116, A File Format to Aid in Security Vulnerability Disclosure", URL: "https://www.rfc-editor.org/rfc/rfc9116.html"}},
		Standards: check.Standards{CWE: []string{"CWE-1188"}, NIST: []string{"RA-5(11)"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			return ForEachSite(ctx, s, func(st Site) check.Result {
				r, err := st.Get(ctx, s, "/.well-known/security.txt")
				p := probe{"/.well-known/security.txt", securityTxt}
				if err == nil && securityTxt(r) {
					if base, ok := softBaseline(ctx, s, st); !softHit(base, ok, p, r) {
						return check.PassR(st.Name, "security.txt is published")
					}
				}
				if err == nil && cutBody(r) {
					return check.IncompleteR(st.Name, cutBodyMsg)
				}
				if noAnswer(err) {
					return check.IncompleteR(st.Name, noAnswerMsg, "/.well-known/security.txt: no answer")
				}
				return check.FailR(st.Name, "No /.well-known/security.txt with a Contact field")
			})
		},
	})
}

// securityTxt marks a real RFC 9116 file: plain text with a Contact field.
var securityTxt = fileHas(`(?i)^contact:[ \t]*\S`)

// staticCORSWildcard returns evidence of a configuration block (the same
// file and the same nginx block, or the same Apache file) that sets
// Access-Control-Allow-Origin to * and Access-Control-Allow-Credentials to
// true as fixed response headers.
func staticCORSWildcard(ctx context.Context, s sys.System) []string {
	var ev []string
	ngx := readServerConf(ctx, s, nginxKind)
	if ngx.tree != nil {
		ngx.tree.walk(func(n *ngxNode) {
			if !n.Block {
				return
			}
			var star, cred *ngxNode
			for _, h := range n.own("add_header") {
				switch strings.ToLower(h.arg(0)) {
				case "access-control-allow-origin":
					if h.arg(1) == "*" {
						star = h
					}
				case "access-control-allow-credentials":
					if strings.EqualFold(h.arg(1), "true") {
						cred = h
					}
				}
			}
			if star != nil && cred != nil {
				ev = append(ev, star.File+": "+star.raw(), cred.File+": "+cred.raw())
			}
		})
	}
	apa := readServerConf(ctx, s, apacheKind)
	star, cred := map[string]string{}, map[string]string{}
	for _, l := range apa.directive("header") {
		v := strings.ToLower(strings.NewReplacer(`"`, "", "'", "").Replace(l.Value))
		f := strings.Fields(v)
		for i, w := range f {
			if w == "access-control-allow-origin" && i+1 < len(f) && f[i+1] == "*" {
				star[l.File] = l.File + ": " + l.Raw
			}
			if w == "access-control-allow-credentials" && i+1 < len(f) && f[i+1] == "true" {
				cred[l.File] = l.File + ": " + l.Raw
			}
		}
	}
	for file, a := range star {
		if b, ok := cred[file]; ok {
			ev = append(ev, a, b)
		}
	}
	sort.Strings(ev)
	return ev
}
