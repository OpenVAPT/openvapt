package academy

// Practitioner modules for the web server, database, mail and DNS hardening
// checks (WEB-NGX, WEB-APA, NET-DB-014 to NET-DB-023, NET-MAIL, NET-DNS).
// Registered from init so no other file's module slice is touched.

func init() {
	Modules = append(Modules, serversDBMail...)
	addGlossary(serversGlossary)
}

var serversGlossary = map[string]string{
	"Cipher Suite":             "The named combination of key exchange, authentication, encryption and integrity algorithms a TLS connection agrees on; weak suites let recorded traffic be decrypted.",
	"OCSP Stapling":            "The web server fetching a signed, time-limited statement that its certificate is not revoked and attaching it to the TLS handshake, so browsers need not ask the certificate authority; it works only for a certificate that names an OCSP responder, which several large certificate authorities no longer provide.",
	"Web Application Firewall": "A filter in front of a web application that inspects requests against rules and blocks or logs attacks; a defence-in-depth layer, not a substitute for fixing the application.",
	"SCRAM-SHA-256":            "A password authentication method that stores a salted, iterated verifier and proves knowledge of the password without sending it; the PostgreSQL default since version 14.",
	"DNSSEC":                   "Digital signatures on DNS records that let a resolver verify answers came from the zone owner and were not altered in transit.",
	"STARTTLS":                 "An extension by which a plaintext mail session upgrades to TLS; opportunistic unless the server requires it.",
}

var serversDBMail = []Module{
	{
		ID: "P18", Title: "Web Server Hardening: nginx and Apache", Level: Practitioner, Minutes: 30,
		Prereqs: []string{"P4", "P5"},
		Summary: "Reading nginx.conf and apache2.conf the way an assessor does: the dozen directives that decide what a server reveals, which TLS it speaks, and which files it will hand out.",
		Objectives: []string{
			"Find the effective value of a directive across nginx.conf, conf.d, sites-enabled and Apache's Include tree.",
			"Explain why banner hiding, directory listing and TRACE are low-cost fixes worth making.",
			"Apply the Mozilla intermediate TLS profile to both servers and explain when OCSP stapling still applies.",
			"Deny dot-prefixed paths so repository and environment files are never served.",
		},
		Sections: []Section{
			{"Where the Configuration Really Lives", []string{
				"nginx reads one file, nginx.conf, and follows every include directive; Debian puts sites in sites-enabled and fragments in conf.d. Apache reads apache2.conf (Debian) or httpd.conf (RHEL) and follows Include and IncludeOptional. A directive set in a fragment can override the main file, so the assessor's view is the merged tree, which nginx -T and apachectl -t -D DUMP_CONFIG print. OpenVAPT builds the same merged view from the files, following includes only under the server's own configuration folder.",
				"The configuration view complements the live probes in WEB-HDR and WEB-EXP. A probe sees one response; the file shows the rule and the line to fix, and it finds a weak setting before a site is published.",
			}},
			{"Banners, Listings and Methods", []string{
				"server_tokens off in nginx and ServerTokens Prod with ServerSignature Off in Apache drop the version from the Server header and error pages. Hiding the version does not fix old software, but there is no reason to publish it (OWASP WSTG-INFO-02). autoindex on and Options Indexes turn folders without an index page into file listings. Debian's default Apache block for /var/www enables Indexes, so a fresh install lists uploads until someone changes it. TraceEnable Off removes an HTTP method that echoes request headers, including cookies, and that nothing legitimate uses.",
				"AllowOverride All lets any .htaccess file under the document root change handlers, options and access rules. Combined with an upload bug, that is how an image becomes a PHP script. AllowOverride None, or a short explicit list such as FileInfo Indexes Limit, keeps those decisions in root-owned configuration.",
			}},
			{"TLS the Mozilla Way", []string{
				"TLS 1.0 and 1.1 are deprecated by RFC 8996. nginx needs ssl_protocols TLSv1.2 TLSv1.3; Apache needs SSLProtocol -all +TLSv1.2 +TLSv1.3, because its default (all -SSLv3) still allows the old versions. The cipher list should be the short Mozilla intermediate set: ECDHE key exchange, AES-GCM or ChaCha20, nothing with RC4, DES, 3DES, MD5, NULL, export or anonymous suites. Both guidelines now set ssl_prefer_server_ciphers off and SSLHonorCipherOrder off, since every listed suite is strong and the client knows its own hardware best.",
				"OCSP stapling (ssl_stapling on; SSLUseStapling On) lets the server attach a signed revocation status to the handshake. It works only when the certificate names an OCSP responder, and that is no longer a given. The CA/Browser Forum made OCSP optional for certificate authorities and CRLs mandatory, effective 15 March 2024. Let's Encrypt removed OCSP addresses from its certificates on 7 May 2025 and switched its responders off on 6 August 2025. It gave privacy as a main reason, because a responder learns which sites a visitor asks about.",
				"A certificate with no OCSP responder URL cannot be stapled, so the stapling directives do nothing for it. WEB-NGX-005 and WEB-APA-007 are worded to match: they concern certificates that still carry an OCSP URL and are not meant to fail one that has none. The direction is CRLs and short-lived certificates. The Baseline Requirements cap new certificates at 200 days from 15 March 2026, 100 days from 15 March 2027 and 47 days from 15 March 2029. Automated renewal is therefore the setting that matters most. The Mozilla profiles also turn nginx session tickets off, because a ticket key that never rotates weakens forward secrecy. The Mozilla SSL Configuration Generator produces a full configuration block for either server; paste it rather than typing cipher names.",
			}},
			{"Dot Files and Limits", []string{
				"A .git folder rebuilds the source and its history; a .env file holds the database password. Debian's Apache default protects only .ht* files. One rule per server covers the whole class: nginx location ~ /\\. { deny all; } with a more specific location for /.well-known/ above it; Apache <DirectoryMatch \"/\\.(git|svn|hg)\"> and <FilesMatch \"^\\.(env|git)\"> with Require all denied. This also protects files deployed by mistake next year.",
				"client_max_body_size and limit_req_zone in nginx bound what one client can upload and how fast it can hit a login page. ModSecurity with the OWASP Core Rule Set, or mod_evasive, adds request filtering to Apache. These are informational in OpenVAPT because the right numbers depend on the application; a filter that is never tuned breaks sites, and one that is never deployed blocks nothing.",
			}},
			{"Proxy and Parser Pitfalls", []string{
				"A reverse proxy forwards to servers you chose. A forward proxy fetches whatever the client names, and an open one lets strangers relay traffic through your address. WEB-APA-012 fails Apache with ProxyRequests On and no access limit, and nginx with a proxy_pass target whose host comes from the client. That can be the Host header, an argument, a cookie or a part of the path.",
				"OpenVAPT reads the nginx configuration as a tree of blocks, so it can apply the inheritance rules nginx applies. A location without a trailing slash, paired with an alias that has one, lets a request step out of the aliased folder. WEB-NGX-008 finds that pattern. WEB-NGX-009 flags return, rewrite and proxy_pass lines built from $uri, because that variable is decoded and can carry a line break into a response header.",
				"Request smuggling needs two servers that read one request differently. WEB-NGX-010 reports nginx, Apache or HAProxy settings that accept header names or request lines the HTTP standard rejects. No malformed request is sent.",
				"An add_header line in a nested block replaces the inherited set instead of adding to it. WEB-NGX-012 fails a block that drops a security header set one level up.",
				"Two TLS conveniences have a cost. Early data can be replayed, so WEB-NGX-011 fails ssl_early_data on when a proxied location does not pass the Early-Data header to the application. Session tickets are encrypted with a key that nginx keeps until it restarts. WEB-NGX-013 asks for tickets off, and notes a ticket key file that could be rotated instead.",
			}},
			{"Access Rules, Captures and Logs", []string{
				"nginx reads allow and deny lines in order and lets in a client that matches none. A list of allowed addresses needs deny all at its end. A return answers before those lines are checked, even when they stand in the server block around it. WEB-NGX-014 reports both.",
				"A location pattern is matched against the decoded path. A class such as [^/] also matches a line break, and WEB-NGX-015 finds such a capture copied into a header, redirect or proxy target. Name the characters you accept instead.",
				"The client also writes the Host header. WEB-NGX-016 reports $http_host passed on to an application, where $host is the name nginx itself used to pick the site.",
				"An incident starts with the access log. WEB-NGX-017 reports a site with its access log off, and an error log that is discarded or left at debug level. WEB-APA-013 reports an Apache site that keeps no access log.",
				"WEB-NGX-018 is informational. It lists TLS sites that share a port with no marked default server, a Referer test that admits an empty Referer, and a public DNS server used for proxy targets.",
			}},
			{"In Summary", []string{
				"A web server is only as hard as its merged configuration. Hide banners and listings, and disable TRACE. Allow only TLS 1.2 and 1.3 with modern ciphers. Staple OCSP only where the certificate still names a responder, and automate renewal. Keep .htaccess overrides narrow, deny dot files everywhere, and bound request sizes and rates.",
			}},
		},
		KeyTerms:      []string{"Cipher Suite", "OCSP Stapling", "Directory Listing", "Web Application Firewall", "TLS", "Fingerprinting"},
		RelatedChecks: []string{"WEB-NGX-", "WEB-APA-", "WEB-APA-012", "WEB-NGX-008", "WEB-NGX-009", "WEB-NGX-010", "WEB-NGX-011", "WEB-NGX-012", "WEB-NGX-013"},
		Lab: []string{
			"Run: openvapt demo --only WEB-NGX-,WEB-APA- --out p18 and, for each finding, write the exact line in nginx.conf or apache2.conf that fixes it.",
			"Compare /etc/nginx/nginx.conf and /etc/apache2/apache2.conf between the two labs (internal/lab/fixtures_servers_db_mail.go) and explain what each changed directive prevents.",
			"On a test machine: nginx -T | grep -nE 'server_tokens|ssl_protocols|autoindex'  and  apachectl -t -D DUMP_CONFIG | grep -nE 'ServerTokens|SSLProtocol|Options' ; find the effective value and the file it came from.",
			"Generate an intermediate profile for your server version at the Mozilla SSL Configuration Generator and list every directive it sets that your current configuration lacks.",
		},
		Quiz: []Question{
			{"Apache has SSLEngine on but no SSLProtocol line. Which versions does it accept?", []string{"Everything except SSLv3, so TLS 1.0 and 1.1 too", "TLS 1.2 and 1.3 only", "TLS 1.3 only", "TLS 1.0 only"}, 0, "The Apache default is all -SSLv3, which still allows the deprecated versions."},
			{"Why does the Mozilla intermediate profile set ssl_prefer_server_ciphers off?", []string{"It is faster for the server", "Every suite in the list is strong, so the client may pick the one its hardware handles best", "nginx requires it", "It turns off TLS 1.3"}, 1, "Server preference mattered when lists still contained weak suites."},
			{"What does AllowOverride All let a .htaccess file do?", []string{"Nothing beyond redirects", "Change the server's TLS certificate", "Change handlers, options and access rules for that folder", "Edit the main apache2.conf file"}, 2, "Overrides move security decisions into files under the document root."},
			{"Which single rule stops nginx serving .git, .env and .svn under any site?", []string{"autoindex off", "client_max_body_size 1m", "server_tokens off", "location ~ /\\. { deny all; }"}, 3, "A deny for every dot-prefixed path segment covers the whole class."},
			{"A certificate has no OCSP responder URL. What does ssl_stapling on do for it?", []string{"Nothing: there is no responder to fetch a status from, so nothing can be stapled", "It makes the certificate valid for longer", "It turns the certificate into a short-lived one", "It publishes a CRL for the site"}, 0, "Stapling attaches a status fetched from the responder the certificate names. Several large certificate authorities have ended OCSP, so CRLs and short lifetimes now carry revocation."},
		},
		Refs: []Ref{{"Mozilla, Server Side TLS guidelines", "https://wiki.mozilla.org/Security/Server_Side_TLS"}, {"Mozilla SSL Configuration Generator", "https://ssl-config.mozilla.org/"}, {"Apache HTTP Server, Security Tips", "https://httpd.apache.org/docs/2.4/misc/security_tips.html"}, {"nginx documentation, ngx_http_ssl_module", "https://nginx.org/en/docs/http/ngx_http_ssl_module.html"}, {"NIST SP 800-52 Rev. 2, Guidelines for TLS Implementations", "https://csrc.nist.gov/pubs/sp/800/52/r2/final"}, {"Let's Encrypt, Ending OCSP Support in 2025", "https://letsencrypt.org/2024/12/05/ending-ocsp"}, {"CA/Browser Forum, Baseline Requirements for TLS Server Certificates (GitHub repository)", "https://github.com/cabforum/servercert/blob/main/docs/BR.md"}, {"OWASP Web Security Testing Guide, Configuration and Deployment Management Testing", "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"}},
	},
	{
		ID: "P19", Title: "Database, Mail and DNS Hardening", Level: Practitioner, Minutes: 30,
		Prereqs: []string{"P8"},
		Summary: "Beyond binding and authentication: the option-file settings that limit what a compromised database credential can do, make mail and database traffic encrypted by rule, and keep DNS honest.",
		Objectives: []string{
			"Read MySQL, PostgreSQL and Redis option files and name the setting behind each finding.",
			"Explain why secure_file_priv, symbolic links and Redis administrative commands turn a database credential into a server compromise.",
			"Move PostgreSQL from md5 to SCRAM-SHA-256 without locking users out.",
			"Harden Postfix and Dovecot TLS, disable VRFY, and hide the BIND version while keeping DNSSEC validation on.",
		},
		Sections: []Section{
			{"When a Database Credential Becomes a Shell", []string{
				"A database server runs as its own user with read and write access to its data folder, and sometimes more. MySQL's LOAD DATA and SELECT ... INTO OUTFILE read and write files with that access; secure_file_priv confines them to one folder or, set to NULL, disables them. With symbolic links allowed, a table can point outside the data directory. Redis CONFIG SET can change the directory and file name it saves to. That is the classic route from an exposed Redis to a cron job or an SSH key. FLUSHALL wipes every key in one command. Renaming those commands, or better an ACL that denies @dangerous for application users, limits what a stolen credential can do.",
				"These are configuration-file signals only. OpenVAPT never connects to the database, so it cannot see anonymous users or a leftover test database; check those with the vendor's own tools under administrator credentials.",
			}},
			{"Passwords and Transport", []string{
				"PostgreSQL's md5 method stores a value that works as the password itself, so a copied catalog is a copied set of credentials. The password method sends the password in the clear unless the session is encrypted. SCRAM-SHA-256 fixes both and is the default since PostgreSQL 14. Migrating safely means setting password_encryption first, having every role reset its password so a SCRAM verifier exists, and only then changing the pg_hba.conf methods.",
				"ssl = on in PostgreSQL and require_secure_transport = ON in MySQL make encryption a server rule rather than a client option. skip-name-resolve in MySQL stops grants depending on DNS answers that an attacker on the path can forge. log_error and log_connections turn silent events, including every successful login, into evidence.",
				"The PostgreSQL trust method asks for no password at all. On local socket rules or loopback host rules it lets every local account connect as any database role, including the superuser. NET-DB-024 reports it. Use peer for socket rules and scram-sha-256 for loopback rules.",
			}},
			{"Mail: Offer TLS, Require TLS, Say Nothing Extra", []string{
				"Postfix smtpd_tls_security_level = may with a real certificate is what other mail servers expect; none means every message arrives in the clear. The default protocol list still admits TLS 1.0 and 1.1, so set smtpd_tls_protocols and smtpd_tls_mandatory_protocols to >=TLSv1.2. disable_vrfy_command = yes stops address enumeration. Dovecot ssl = required refuses any command before TLS, which completes the plaintext-authentication control: with ssl = yes a client may still keep the whole session unencrypted.",
				"A configuration file says what a service should do; asking the service shows what it does. On ports 587, 143, 110 and 25 a session starts in clear text and changes to TLS after the STARTTLS command (STLS in POP3). OpenVAPT asks each of these services through 127.0.0.1, without logging in. It reports a login without TLS (NET-MAIL-005), old TLS versions (NET-MAIL-006), weak cipher suites (NET-MAIL-007), an old certificate (NET-MAIL-008) and a small key (NET-MAIL-009). RFC 8314 prefers ports 465, 993 and 995, where TLS starts with the first byte and nothing is sent in the clear.",
				"Port 25 is different. There other mail servers deliver mail, and the sender uses TLS only when it is offered. A public server must therefore offer TLS but not demand it, and a rule that is too strict can make an old sender fall back to clear text. TLS on this port stops someone who listens, not someone who can change the traffic, who can simply remove the offer. MTA-STS and DANE exist to close that gap. This is why NET-MAIL-010 is Low while a login without TLS is High.",
			}},
			{"DNS: Hide the Version, Validate the Answers", []string{
				"A CHAOS query for version.bind returns the exact BIND release unless options sets a version string. DNSSEC validation (dnssec-validation auto) lets a recursive resolver reject forged answers for signed zones. BIND 9.16 and newer enable it by default. An explicit no is a deliberate weakening and the one state OpenVAPT flags.",
			}},
			{"In Summary", []string{
				"Databases, mail and DNS fail the same way: they listen too widely, trust too much and say too much. Bind to what you need, and require strong password verifiers and TLS on the wire. Rename or restrict dangerous commands, and offer and require TLS for mail. Hide the DNS version and validate answers with DNSSEC.",
			}},
		},
		KeyTerms:      []string{"SCRAM-SHA-256", "DNSSEC", "STARTTLS", "Least Privilege", "Open Relay", "Hardening"},
		RelatedChecks: []string{"NET-DB-014", "NET-DB-015", "NET-DB-016", "NET-DB-017", "NET-DB-018", "NET-DB-019", "NET-DB-020", "NET-DB-021", "NET-DB-022", "NET-DB-023", "NET-MAIL-", "NET-DNS-", "NET-DB-024"},
		Lab: []string{
			"Run: openvapt demo --only NET-DB-,NET-MAIL-,NET-DNS- --out p19 and group the findings into three buckets: limits what a credential can do, makes transport encrypted, produces evidence.",
			"Read /etc/mysql/conf.d/hardening.cnf, the PostgreSQL files and redis.conf in the hardened lab (internal/lab/fixtures_servers_db_mail.go) and write one sentence per line on what it prevents.",
			"Write the ordered steps to move a PostgreSQL 13 cluster from md5 to scram-sha-256 without locking out the application, and say what breaks if the order is wrong.",
			"On a test resolver: dig @127.0.0.1 version.bind txt chaos +short  and  dig @127.0.0.1 dnssec-failed.org a ; explain what each answer shows.",
		},
		Quiz: []Question{
			{"What does secure_file_priv = NULL do?", []string{"Disables password checks", "Allows file import and export from any folder", "Deletes the data directory", "Disables file import and export statements entirely"}, 3, "NULL turns off LOAD DATA and INTO OUTFILE file access."},
			{"Why is a PostgreSQL md5 verifier worse than it sounds?", []string{"The stored value itself authenticates, so a leaked catalog is a leaked password set", "It is slow", "It only works over IPv4", "It cannot be used over TLS"}, 0, "md5 verifiers are usable directly; SCRAM verifiers are not."},
			{"What is the correct order when moving to SCRAM-SHA-256?", []string{"Change pg_hba.conf first, then passwords", "Reinstall PostgreSQL", "Set password_encryption, reset every password, then change pg_hba.conf", "Change passwords only; pg_hba.conf does not matter"}, 2, "Roles must have a SCRAM verifier before pg_hba.conf demands one."},
			{"Dovecot has ssl = yes. Can a client read mail without TLS?", []string{"No, yes means mandatory", "Yes, TLS is offered but not required; ssl = required refuses plaintext sessions", "Only on port 993", "Only if the client uses IPv6"}, 1, "yes is opportunistic; required is the enforcing value."},
			{"Why should a public mail server offer TLS on port 25 but not require it?", []string{"Port 25 cannot carry TLS", "TLS on port 25 needs a password", "Mail from servers without TLS would be lost, and TLS that is merely offered already stops someone who only listens", "Certificates are not allowed on port 25"}, 2, "Between mail servers TLS is opportunistic. For logins on ports 587, 143 and 110 it should be required."},
			{"Why is Redis CONFIG SET dangerous on an exposed Redis?", []string{"It encrypts every key", "It only changes the memory limit", "It restarts Redis", "It can change where Redis saves its data, a classic route to a cron job or SSH key"}, 3, "Pointing the save directory at a cron folder or authorized_keys turns a database write into code execution or a login. Rename or restrict the command."},
		},
		Refs: []Ref{{"MySQL 8.4 Reference Manual, Security Guidelines", "https://dev.mysql.com/doc/refman/8.4/en/security-guidelines.html"}, {"PostgreSQL, Password Authentication", "https://www.postgresql.org/docs/current/auth-password.html"}, {"Redis Security", "https://redis.io/docs/latest/operate/oss_and_stack/management/security/"}, {"Postfix TLS Support", "https://www.postfix.org/TLS_README.html"}, {"Dovecot SSL/TLS Configuration", "https://doc.dovecot.org/main/core/config/ssl.html"}, {"NIST SP 800-81 Rev. 3, Secure Domain Name System (DNS) Deployment Guide", "https://csrc.nist.gov/pubs/sp/800/81/r3/final"}, {"NIST SP 800-177 Rev. 1, Trustworthy Email", "https://csrc.nist.gov/pubs/sp/800/177/r1/final"}, {"RFC 8314, Cleartext Considered Obsolete: Use of TLS for Email Submission and Access", "https://www.rfc-editor.org/rfc/rfc8314.html"}, {"RFC 3207, SMTP Service Extension for Secure SMTP over TLS", "https://www.rfc-editor.org/rfc/rfc3207.html"}, {"RFC 9325, Recommendations for Secure Use of TLS and DTLS", "https://www.rfc-editor.org/rfc/rfc9325.html"}},
	},
}
