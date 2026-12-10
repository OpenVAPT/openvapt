package web

import (
	"context"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// WEB-NGX: nginx hardening read from the configuration tree (nginx.conf and
// its includes). Detection only. These complement the HTTP probes in
// WEB-HDR and WEB-EXP, which see the live response: the file view catches
// a weak setting before a site is published and explains which line to fix.

var refNginxDocs = check.Ref{Title: "nginx documentation, ngx_http_core_module", URL: "https://nginx.org/en/docs/http/ngx_http_core_module.html"}
var refNginxSSL = check.Ref{Title: "nginx documentation, ngx_http_ssl_module", URL: "https://nginx.org/en/docs/http/ngx_http_ssl_module.html"}
var refMozillaTLS = check.Ref{Title: "Mozilla, Server Side TLS guidelines", URL: "https://wiki.mozilla.org/Security/Server_Side_TLS"}
var refMozillaGen = check.Ref{Title: "Mozilla SSL Configuration Generator", URL: "https://ssl-config.mozilla.org/"}
var refNISTTLS = check.Ref{Title: "NIST SP 800-52 Rev. 2, Guidelines for TLS Implementations", URL: "https://csrc.nist.gov/pubs/sp/800/52/r2/final"}
var refOpenSSLConfig = check.Ref{Title: "OpenSSL, config(5): system default TLS settings (MinProtocol)", URL: "https://docs.openssl.org/3.0/man5/config/"}
var refWSTGFinger = check.Ref{Title: "OWASP WSTG-INFO-02, Fingerprint Web Server", URL: "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server/"}

var refRFC9325 = check.Ref{Title: "RFC 9325, Recommendations for Secure Use of TLS and DTLS", URL: "https://www.rfc-editor.org/rfc/rfc9325.html"}
var refLEOCSP = check.Ref{Title: "Let's Encrypt, Ending OCSP Support in 2025", URL: "https://letsencrypt.org/2024/12/05/ending-ocsp/"}
var refCABOCSP = check.Ref{Title: "CA/Browser Forum, Ballot SC-063: Make OCSP Optional, Require CRLs", URL: "https://cabforum.org/2023/07/14/ballot-sc063v4-make-ocsp-optional-require-crls-and-incentivize-automation/"}
var refRFC5077 = check.Ref{Title: "RFC 5077, TLS Session Resumption without Server-Side State", URL: "https://www.rfc-editor.org/rfc/rfc5077.html"}

// ocspNote is the shared explanation of when stapling still matters.
const ocspNote = "Stapling only works when the certificate names an OCSP responder. Some certificate authorities, Let's Encrypt among them since 2025, no longer put one in their certificates, and the CA/Browser Forum made OCSP optional, so a site with such a certificate cannot staple and loses nothing. Check with  openssl x509 -noout -ocsp_uri -in <certificate> : if it prints a URL, turn stapling on; if it prints nothing, ignore this note."

func nginxTLSConfigured(c serverConf) bool {
	return c.anyValue("ssl_certificate") || c.has("listen", func(v string) bool { return strings.Contains(v, " ssl") || strings.HasSuffix(v, "ssl") })
}

func init() {
	on := func(v string) bool { return v == "on" }
	off := func(v string) bool { return v == "off" }

	registerServerRule(serverRule{
		id: "WEB-NGX-001", title: "nginx Version Shown in Server Header", sev: check.Low, cat: check.CatExposure,
		cvss:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
		summary:   "nginx does not set server_tokens off, so responses and error pages carry the exact nginx version.",
		rationale: "The version string lets an attacker pick advisories that match the server instead of guessing. Hiding it is not a fix for old software, but there is no reason to publish it.",
		detection: "Reads nginx.conf and its includes under /etc/nginx and looks for server_tokens. Fails when the directive is absent (default on) or set to on or build.",
		fix:       "In the http block of nginx.conf add  server_tokens off;  then run nginx -t and reload.",
		verify:    "curl -sI https://<site>/ | grep -i '^server:'  should print Server: nginx with no version.",
		refs:      []check.Ref{refNginxDocs, refWSTGFinger},
		std:       check.Standards{CWE: []string{"CWE-497"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.6"}, WSTG: []string{"WSTG-INFO-02"}, NIST: []string{"CM-6", "SI-11"}, CISTopic: "Web server banner and version disclosure"},
		kind:      nginxKind,
		evaluate: func(c serverConf) (bool, []string) {
			bad := !c.has("server_tokens", off) || c.has("server_tokens", func(v string) bool { return v == "on" || v == "build" })
			ev := c.evidenceFor("server_tokens")
			if len(ev) == 0 {
				ev = []string{"server_tokens is not set; the default is on"}
			}
			return bad, ev
		},
	})

	registerServerRule(serverRule{
		id: "WEB-NGX-002", title: "nginx Directory Listing Enabled in Configuration", sev: check.Medium, cat: check.CatExposure,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		summary:   "An nginx server or location block sets autoindex on.",
		rationale: "Directory listings publish every file in a folder, including uploads, backups and scripts that were never linked. The configuration view finds this even for folders the probe check did not request.",
		detection: "Reads the nginx configuration tree and flags every  autoindex on;  directive. The nginx default is off, so an absent directive passes.",
		fix:       "Remove  autoindex on;  or set  autoindex off;  in that block. Where a listing is really needed, protect the location with auth_basic or an allow list.",
		verify:    "nginx -T | grep -n autoindex  should show only off or nothing.",
		refs:      []check.Ref{{Title: "nginx documentation, ngx_http_autoindex_module", URL: "https://nginx.org/en/docs/http/ngx_http_autoindex_module.html"}},
		std:       check.Standards{CWE: []string{"CWE-548"}, OWASP: []string{"A01:2025", "A02:2025"}, ASVS: []string{"13.4.3"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"CM-7", "AC-3"}, CISTopic: "Web server directory listing"},
		kind:      nginxKind,
		evaluate: func(c serverConf) (bool, []string) {
			return c.has("autoindex", on), c.evidenceFor("autoindex")
		},
		passMsg: "autoindex is off or not enabled",
	})

	registerServerRule(serverRule{
		id: "WEB-NGX-003", title: "nginx Allows TLS 1.0 or 1.1", sev: check.High, cat: check.CatCrypto,
		cvss:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
		summary:   "ssl_protocols lists SSLv3, TLSv1 or TLSv1.1, or is not set on a TLS-enabled server, so the allowed version depends on the nginx build.",
		rationale: "TLS 1.0 and 1.1 are deprecated by RFC 8996 and lack the protections of TLS 1.2 and 1.3. Clients that negotiate them are exposed to downgrade and known cipher weaknesses. The directive is not the last word: nginx uses the system OpenSSL, and when its configuration already sets a floor of TLS 1.2 (MinProtocol in openssl.cnf on Debian 12 and Ubuntu 22.04 and later, or a crypto policy of DEFAULT, FUTURE or FIPS on the RHEL family) the old versions cannot be negotiated whatever the directive lists. In that case the check reports Pass and names the floor, because rating a server High for a line that has no effect would contradict the live handshake checks (WEB-TLS). The directive is still worth tidying so the configuration says what it does.",
		detection: "Skipped when no server block is served over TLS (no ssl_certificate and no listen ... ssl). Otherwise reads every ssl_protocols directive in the nginx configuration tree. Any listed version below TLSv1.2 fails, unless /etc/crypto-policies/config or openssl.cnf (with its .include files) shows the system library already refuses TLS 1.0 and 1.1, in which case the result is Pass with the floor as evidence. When no ssl_protocols is set and the floor is unknown, the result is Incomplete because the default changed between nginx releases.",
		fix:       "Set  ssl_protocols TLSv1.2 TLSv1.3;  in the http block (the Mozilla intermediate profile), run nginx -t and reload.",
		verify:    "openssl s_client -connect 127.0.0.1:443 -servername <site> -tls1_1  should fail to connect.",
		refs:      []check.Ref{refNginxSSL, refMozillaTLS, refNISTTLS, {Title: "RFC 8996, Deprecating TLS 1.0 and TLS 1.1", URL: "https://www.rfc-editor.org/rfc/rfc8996.html"}, refOpenSSLConfig},
		std:       check.Standards{CWE: []string{"CWE-326", "CWE-327"}, OWASP: []string{"A04:2025"}, ASVS: []string{"12.1.1"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-8", "SC-13"}, CISTopic: "TLS protocol versions"},
		kind:      nginxKind,
		wantFloor: true,
		skip: func(c serverConf) (bool, string) {
			return !nginxTLSConfigured(c), "No server block is served over TLS (no ssl_certificate or listen ... ssl), so the protocol list has nothing to protect"
		},
		evaluate: func(c serverConf) (bool, []string) {
			ev := weakProtocolLines(c, "ssl_protocols")
			if len(ev) > 0 {
				if floorOverrides(c) {
					return false, append(ev, c.tlsFloor.Evidence)
				}
				return true, ev
			}
			ev = c.evidenceFor("ssl_protocols")
			if c.tlsFloor.Known {
				ev = append(ev, c.tlsFloor.Evidence)
			}
			return false, ev
		},
		passMsg: "ssl_protocols allows only TLS 1.2 or newer",
		pass: func(c serverConf) string {
			if len(weakProtocolLines(c, "ssl_protocols")) > 0 {
				return floorPassMsg
			}
			if !c.anyValue("ssl_protocols") {
				return "ssl_protocols is not set, but the system crypto library floor refuses TLS 1.0 and 1.1"
			}
			return "ssl_protocols allows only TLS 1.2 or newer"
		},
		incomplete: func(c serverConf) (bool, string) {
			return !c.anyValue("ssl_protocols") && !floorOverrides(c), "TLS is configured but ssl_protocols is not set; the default depends on the nginx version, so set it explicitly"
		},
	})

	registerServerRule(serverRule{
		id: "WEB-NGX-004", title: "nginx Cipher List Includes Weak Suites", sev: check.High, cat: check.CatCrypto,
		cvss:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
		summary:   "ssl_ciphers includes NULL, export, DES or 3DES, RC4, MD5, anonymous, RSA key exchange or other legacy suites, or lowers the OpenSSL security level.",
		rationale: "Weak suites allow recorded traffic to be decrypted or sessions to be hijacked. Modern clients already prefer strong suites, so the Mozilla guidelines recommend a short explicit list and ssl_prefer_server_ciphers off.",
		detection: "Reads every ssl_ciphers directive as an OpenSSL cipher string. Flags the groups LOW, EXP or EXPORT, NULL, eNULL, aNULL, ADH, AECDH, RC4, 3DES, DES, MD5, kRSA, SHA1, MEDIUM, PSK, SRP, IDEA, SEED and CAMELLIA, bare ALL, HIGH without !aNULL, @SECLEVEL=0 or 1, and explicit suite names that use RSA key exchange, a weak cipher or a CBC suite with a SHA-1 MAC. A class removed with ! is not flagged, and + tokens only reorder. DEFAULT is not flagged, because current OpenSSL already leaves the worst suites out of it. ssl_prefer_server_ciphers on is reported as evidence only.",
		fix:       "Use the Mozilla intermediate list, for example  ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;  and  ssl_prefer_server_ciphers off;",
		verify:    "Run the nmap ssl-enum-ciphers script against 127.0.0.1 port 443 under your own test plan; it should list only grade A suites.",
		refs:      []check.Ref{refMozillaGen, refMozillaTLS, refRFC9325, {Title: "OpenSSL, openssl-ciphers(1): cipher list format", URL: "https://docs.openssl.org/3.0/man1/openssl-ciphers/"}},
		std:       check.Standards{CWE: []string{"CWE-327"}, OWASP: []string{"A04:2025"}, ASVS: []string{"12.1.2"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-8", "SC-13"}, CISTopic: "TLS cipher suites"},
		kind:      nginxKind,
		evaluate: func(c serverConf) (bool, []string) {
			var ev []string
			bad := false
			for _, l := range c.directive("ssl_ciphers") {
				if w := weakCiphers(l.Value); len(w) > 0 {
					bad = true
					ev = append(ev, l.File+": weak tokens "+strings.Join(w, ", "))
				}
			}
			if c.has("ssl_prefer_server_ciphers", on) {
				ev = append(ev, "ssl_prefer_server_ciphers on (Mozilla recommends off for modern and intermediate profiles)")
			}
			return bad, ev
		},
		passMsg: "No weak cipher token is listed",
	})

	registerServerRule(serverRule{
		id: "WEB-NGX-005", title: "nginx OCSP Stapling Not Enabled", sev: check.Info, cat: check.CatCrypto,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		summary:   "A TLS-enabled nginx does not set ssl_stapling on. This matters only when the certificate names an OCSP responder.",
		rationale: "With stapling, the server attaches a signed revocation status to the handshake, so the browser does not have to ask the certificate authority and reveal which site it visits. " + ocspNote + " The result is informational: OCSP is being wound down, and a missing staple is not a weakness an attacker can use by itself.",
		detection: "When TLS is configured, reads ssl_stapling and ssl_stapling_verify from the nginx configuration tree and reports when ssl_stapling is not on. Stapling is judged only when a certificate this machine serves names an OCSP responder: one ordinary handshake with 127.0.0.1 per https site (at most 20) reads the responder URLs from the leaf certificate, and nothing connects to the responder. When every certificate read names none, the result is Skip. When no certificate could be read, the configuration is judged alone and the evidence says so. The finding is informational and does not affect the risk summary.",
		fix:       "Run  openssl x509 -noout -ocsp_uri -in <certificate> . If it prints a URL, add  ssl_stapling on; ssl_stapling_verify on;  and a  resolver  directive, then reload. If it prints nothing, no change is needed.",
		verify:    "openssl s_client -connect 127.0.0.1:443 -servername <site> -status  prints OCSP Response Status: successful when the certificate has a responder and stapling is on.",
		refs:      []check.Ref{refNginxSSL, refLEOCSP, refCABOCSP, refMozillaGen},
		std:       check.Standards{CWE: []string{"CWE-299"}, OWASP: []string{"A04:2025"}, ASVS: []string{"12.1.4"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-8", "SC-17"}, CISTopic: "Certificate status checking"},
		kind:      nginxKind,
		skipSys:   ocspSkip(nginxTLSConfigured, "ssl_stapling"),
		evaluateSys: func(ctx context.Context, s sys.System, c serverConf) (bool, []string) {
			if !nginxTLSConfigured(c) {
				return false, []string{"TLS is not configured in nginx; nothing to staple"}
			}
			ev := c.evidenceFor("ssl_stapling", "ssl_stapling_verify")
			if !c.anyValue("ssl_stapling") {
				ev = append(ev, "ssl_stapling is not set; the default is off")
			}
			bad := !c.has("ssl_stapling", on)
			if bad {
				ev = append(ev, ocspEvidence(ctx, s)...)
			}
			return bad, ev
		},
	})

	registerServerRule(serverRule{
		id: "WEB-NGX-013", title: "nginx TLS Session Tickets Left On", sev: check.Low, cat: check.CatCrypto,
		cvss:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
		summary:   "A TLS-enabled nginx leaves ssl_session_tickets on, so sessions are resumed with a ticket key that nginx keeps until it is restarted.",
		rationale: "Session tickets are encrypted with a key held in server memory. nginx creates it at start and does not rotate it, so on a long-running server one key protects weeks of TLS 1.2 sessions; anyone who later obtains it can decrypt recorded traffic, which weakens forward secrecy. The Mozilla server profiles turn tickets off for this reason.",
		detection: "When TLS is configured, reads ssl_session_tickets from the nginx configuration tree and judges every server block that listens with ssl by the value in effect there (its own, or the one inherited from the http block). Fails unless that value is off (the default is on). A ssl_session_ticket_key file is reported as evidence, because rotating that file on a schedule is the other accepted fix.",
		fix:       "Add  ssl_session_tickets off;  in the http block and reload. If tickets are needed for performance, set ssl_session_ticket_key files and rotate them at least daily.",
		verify:    "nginx -T | grep -n ssl_session_tickets  should show off.",
		refs:      []check.Ref{refNginxSSL, refMozillaGen, refRFC5077},
		std:       check.Standards{CWE: []string{"CWE-326"}, OWASP: []string{"A04:2025"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-8", "SC-12"}, CISTopic: "TLS session resumption"},
		kind:      nginxKind,
		evaluate: func(c serverConf) (bool, []string) {
			if !nginxTLSConfigured(c) {
				return false, []string{"TLS is not configured in nginx; no session tickets are issued"}
			}
			ev := c.evidenceFor("ssl_session_tickets", "ssl_session_ticket_key")
			// Judge every TLS server block by the value in effect there: a
			// server-level setting replaces the one from the http block.
			var bad []string
			servers := 0
			for _, srv := range c.ngxServers() {
				if !ngxTLSServer(srv) {
					continue
				}
				servers++
				d := srv.effective("ssl_session_tickets")
				switch {
				case len(d) == 0:
					bad = append(bad, ngxLabel(srv)+": ssl_session_tickets is not set; the default is on")
				case !strings.EqualFold(d[len(d)-1].arg(0), "off"):
					bad = append(bad, ngxLabel(srv)+": "+d[len(d)-1].raw()+" is in effect")
				}
			}
			if servers > 0 {
				return len(bad) > 0, append(bad, ev...)
			}
			if !c.anyValue("ssl_session_tickets") {
				ev = append(ev, "ssl_session_tickets is not set; the default is on")
			}
			return !c.has("ssl_session_tickets", off), ev
		},
		passMsg: "ssl_session_tickets is off, or TLS is not configured",
	})

	registerServerRule(serverRule{
		id: "WEB-NGX-006", title: "nginx Request Limits Not Configured", sev: check.Info, cat: check.CatConfig,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		summary:   "nginx sets no client_max_body_size, limit_req_zone or limit_conn_zone, so request size and rate rely on defaults alone.",
		rationale: "Explicit limits bound what one client can upload or how fast it can call login and search pages. They are an availability and brute-force control, informational here because the right values depend on the application.",
		detection: "Reads the configuration tree for client_max_body_size, limit_req_zone and limit_conn_zone. Reports Info when none is present.",
		fix:       "Set  client_max_body_size  to what the application needs (the default is 1m) and add  limit_req_zone  for login and API locations with a sensible rate. See the nginx limit_req and limit_conn module documentation.",
		verify:    "nginx -T | grep -nE 'client_max_body_size|limit_(req|conn)_zone'",
		refs:      []check.Ref{{Title: "nginx documentation, ngx_http_limit_req_module", URL: "https://nginx.org/en/docs/http/ngx_http_limit_req_module.html"}, refNginxDocs},
		std:       check.Standards{CWE: []string{"CWE-770", "CWE-307"}, OWASP: []string{"A02:2025", "A07:2025"}, ASVS: []string{"2.4.1"}, NIST: []string{"SC-5", "AC-7"}, CISTopic: "Web server request limits"},
		kind:      nginxKind,
		evaluate: func(c serverConf) (bool, []string) {
			size := c.anyValue("client_max_body_size")
			rate := c.anyValue("limit_req_zone") || c.anyValue("limit_conn_zone")
			bad := !size && !rate
			ev := c.evidenceFor("client_max_body_size", "limit_req_zone", "limit_conn_zone")
			if bad {
				ev = []string{"no client_max_body_size, limit_req_zone or limit_conn_zone directive"}
			}
			return bad, ev
		},
		passMsg: "Request size or rate limits are configured",
	})

	registerServerRule(serverRule{
		id: "WEB-NGX-007", title: "nginx Serves Hidden Files and Folders", sev: check.Medium, cat: check.CatExposure,
		cvss:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		summary:   "A server block that serves files has no location denying paths that begin with a dot, so .git, .env, .svn and .htaccess files under its document root are served if present.",
		rationale: "Dot files hold repository history, credentials and server rules. One deny rule for every path segment starting with a dot removes a whole class of leaks, including files deployed by mistake later.",
		detection: "Parses the nginx configuration into its server blocks. For every server block that serves files (a root or alias in it, or a root inherited from the http block), looks for a regular expression location whose pattern matches a dot after a slash (for example  location ~ /\\.  ) and that denies access (deny all or return 403, 404 or 444). Fails and names each server block that has none: a rule in one virtual host does not protect another. Two cases pass without the rule: a server block with a return directive of its own (it answers every request with a redirect or status and serves no file), and a server block whose only document root is a packaged default folder (/var/www/html or /usr/share/nginx/html) in which no name begins with a dot; for that the names in the folder are listed and no file is opened.",
		fix:       "Add to every server block:  location ~ /\\. { deny all; access_log off; log_not_found off; }  and keep .well-known reachable with a more specific  location ^~ /.well-known/  block before it.",
		verify:    "curl -s -o /dev/null -w '%{http_code}' https://<site>/.git/HEAD  should print 403 or 404.",
		refs:      []check.Ref{refNginxDocs, {Title: "OWASP WSTG-CONF-04, Review Old Backup and Unreferenced Files", URL: "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information/"}},
		std:       check.Standards{CWE: []string{"CWE-538", "CWE-527"}, OWASP: []string{"A02:2025"}, ASVS: []string{"13.4.1", "13.4.7"}, WSTG: []string{"WSTG-CONF-04"}, NIST: []string{"CM-7", "SC-28"}, CISTopic: "Web server access to hidden files"},
		kind:      nginxKind,
		evaluateSys: func(_ context.Context, s sys.System, c serverConf) (bool, []string) {
			var bad, good []string
			for _, srv := range c.ngxServers() {
				if !ngxServesFiles(srv) {
					continue
				}
				if ngxDeniesDotPaths(srv) {
					good = append(good, ngxLabel(srv)+": a location denies dot paths")
				} else if root, ok := ngxPlaceholderSite(s, srv); ok {
					good = append(good, ngxLabel(srv)+": serves only the packaged default folder "+root+", which holds no dot file or folder; add the deny rule before putting a site there")
				} else {
					bad = append(bad, ngxLabel(srv)+": no  location ~ /\\.  block that denies access")
				}
			}
			if len(bad) > 0 {
				return true, bad
			}
			if len(good) == 0 {
				return false, []string{"no nginx server block has a root or alias directive; it serves no files directly"}
			}
			return false, good
		},
		passMsg: "Every server block that serves files denies dot paths or holds no dot file in a packaged default folder, or none serves files",
	})
}

// ngxTLSServer reports whether a server block serves TLS: a listen with the
// ssl parameter, or a certificate of its own.
func ngxTLSServer(srv *ngxNode) bool {
	for _, l := range srv.own("listen") {
		for _, a := range l.Args[min(1, len(l.Args)):] {
			if strings.EqualFold(a, "ssl") {
				return true
			}
		}
	}
	return len(srv.own("ssl_certificate")) > 0
}

// ngxPackagedRoots are the folders the distribution packages serve their
// placeholder page from.
var ngxPackagedRoots = []string{"/var/www/html", "/usr/share/nginx/html"}

// ngxPlaceholderSite reports a server block whose only document root is a
// packaged default folder that holds no dot file or folder today (names are
// listed; nothing is opened). root is that folder.
func ngxPlaceholderSite(s sys.System, srv *ngxNode) (root string, ok bool) {
	if len(srv.find("alias")) > 0 {
		return "", false
	}
	roots := srv.find("root")
	if len(roots) == 0 {
		roots = srv.effective("root")
	}
	for _, r := range roots {
		dir := strings.TrimSuffix(r.arg(0), "/")
		if root != "" && dir != root {
			return "", false
		}
		root = dir
	}
	packaged := false
	for _, p := range ngxPackagedRoots {
		packaged = packaged || p == root
	}
	if !packaged {
		return "", false
	}
	hidden, err := s.Glob(root + "/.*")
	return root, err == nil && len(hidden) == 0
}

// ngxServesFiles reports whether a server block publishes files from disk:
// it or one of its locations sets root or alias, or it inherits a root from
// the http block and does not hand every request to an upstream. A server
// block with a return directive of its own answers every request with that
// status or redirect and serves no file, whatever root it carries.
func ngxServesFiles(srv *ngxNode) bool {
	if len(srv.own("return")) > 0 {
		return false
	}
	if len(srv.own("root")) > 0 || len(srv.find("root")) > 0 || len(srv.find("alias")) > 0 {
		return true
	}
	if len(srv.effective("root")) == 0 {
		return false
	}
	for _, loc := range srv.own("location") {
		if loc.Block && len(loc.Args) == 1 && loc.Args[0] == "/" && ngxPassesUpstream(loc) {
			return false
		}
	}
	return true
}

var ngxPassDirectives = []string{"proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass"}

func ngxPassesUpstream(loc *ngxNode) bool {
	for _, d := range ngxPassDirectives {
		if len(loc.own(d)) > 0 {
			return true
		}
	}
	return false
}

// ngxDeniesDotPaths reports whether a server block has a regular expression
// location that covers every dot-prefixed path segment and refuses it.
func ngxDeniesDotPaths(srv *ngxNode) bool {
	for _, loc := range srv.find("location") {
		if !loc.Block || len(loc.Args) != 2 || (loc.Args[0] != "~" && loc.Args[0] != "~*") || !dotPattern(loc.Args[1]) {
			continue
		}
		for _, d := range loc.own("deny") {
			if d.arg(0) == "all" {
				return true
			}
		}
		for _, r := range loc.own("return") {
			if c := r.arg(0); c == "403" || c == "404" || c == "444" {
				return true
			}
		}
	}
	return false
}

// dotPattern reports a location pattern that matches a dot right after a
// slash and is not limited to one literal name such as /\.ht.
func dotPattern(p string) bool {
	for _, lead := range []string{`(^|/)\.`, `/\.`} {
		i := strings.Index(p, lead)
		if i < 0 {
			continue
		}
		rest := p[i+len(lead):]
		return rest == "" || strings.ContainsRune("([.*$", rune(rest[0]))
	}
	return false
}
