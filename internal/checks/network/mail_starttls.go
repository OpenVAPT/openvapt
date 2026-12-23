package network

import (
	"context"
	"crypto/tls"
	"errors"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// NET-MAIL-005 to NET-MAIL-010: what the mail services on this machine do when
// asked for TLS. The probe (sys.StartTLS) sends the greeting, STARTTLS or
// STLS and a handshake, through 127.0.0.1 only. The judging is that of the
// NET-TLS checks. Ports 587, 143 and 110 serve people who log in; port 25
// serves other mail servers, for which RFC 9325 section 5.2 sees any TLS as
// better than none, so it has one Low check of its own.

var (
	refRFC8314 = check.Ref{Title: "RFC 8314, Cleartext Considered Obsolete: Use of TLS for Email Submission and Access", URL: "https://www.rfc-editor.org/rfc/rfc8314.html"}
	refRFC3207 = check.Ref{Title: "RFC 3207, SMTP Service Extension for Secure SMTP over TLS", URL: "https://www.rfc-editor.org/rfc/rfc3207.html"}
	refRFC9325 = check.Ref{Title: "RFC 9325, Recommendations for Secure Use of TLS and DTLS", URL: "https://www.rfc-editor.org/rfc/rfc9325.html"}
	refEximTLS = check.Ref{Title: "Exim Specification, Encrypted SMTP Connections Using TLS/SSL", URL: "https://www.exim.org/exim-html-current/doc/html/spec_html/ch-encrypted_smtp_connections_using_tlsssl.html"}
	refNISTKey = check.Ref{Title: "NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths", URL: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"}
)

// mailLoginPorts are the ports people and their mail programs log in to.
var mailLoginPorts = []int{587, 143, 110}

const mailProbeText = "For each of these ports that accepts connections from the network, connects through 127.0.0.1, reads the greeting, sends EHLO (SMTP only) and STARTTLS or STLS, and makes a TLS handshake. It never logs in and sends no mail command. The mail log can show these connections, about 20 for each port, some of them as failed handshakes. An answer that does not follow the protocol, a timeout, or a port that does not answer on 127.0.0.1 gives Incomplete. A service that treats connections from the machine itself in another way than others may show a different result to the network. "

// mailSession is one mail service and its answer to a request for TLS 1.2 or
// 1.3.
type mailSession struct {
	target string
	port   int
	probe  tlsProbe
	info   sys.MailTLS
	err    error
}

// noTLS reports whether the service answered that it has no STARTTLS.
func (m mailSession) noTLS() bool { return errors.Is(m.err, sys.ErrNoStartTLS) }

// mailRun asks each mail service on ports that accepts network connections
// for TLS and hands the answer to judge.
func mailRun(ports []int, judge func(context.Context, mailSession) []check.Result) func(context.Context, sys.System) []check.Result {
	return func(ctx context.Context, s sys.System) []check.Result {
		ls, err := collect.Listeners(s)
		if err != nil {
			return []check.Result{check.IncompleteR("mail services", "The listening ports could not be read", err.Error())}
		}
		var out []check.Result
		local := false
		for _, p := range ports {
			port := strconv.Itoa(p)
			target := strings.ToUpper(sys.MailProtocol(port)) + " on port " + port
			var all, loopback bool
			var public []string
			for _, l := range ls {
				if l.Port != p || !strings.HasPrefix(l.Proto, "tcp") {
					continue
				}
				all = all || l.IP.IsUnspecified()
				loopback = loopback || !l.Public()
				if l.Public() {
					public = append(public, l.String())
				}
			}
			if len(public) == 0 {
				local = local || loopback
				continue
			}
			if !all && !loopback {
				out = append(out, check.IncompleteR(target, "The service does not listen on 127.0.0.1, the only address OpenVAPT connects to", public...))
				continue
			}
			name := firstSiteName(s)
			m := mailSession{target: target, port: p}
			m.info, m.err = s.StartTLS(ctx, port, name, tls.VersionTLS12, tls.VersionTLS13, nil)
			m.probe = func(ctx context.Context, minV, maxV uint16, suites ...uint16) (sys.TLSInfo, error) {
				i, err := s.StartTLS(ctx, port, name, minV, maxV, suites)
				return i.TLSInfo, err
			}
			for _, r := range judge(ctx, m) {
				if loopback {
					r.Evidence = append(r.Evidence, "asked at 127.0.0.1; a different service may answer at "+strings.Join(public, ", "))
				}
				out = append(out, r)
			}
		}
		if len(out) == 0 {
			if local {
				return []check.Result{check.SkipR("mail services", "The mail service accepts connections from this machine only")}
			}
			return []check.Result{check.SkipR("mail services", "No mail service listens on the ports of this check")}
		}
		return out
	}
}

// overTLS wraps a judge that needs a completed handshake.
func overTLS(judge func(context.Context, mailSession) check.Result) func(context.Context, mailSession) []check.Result {
	return func(ctx context.Context, m mailSession) []check.Result {
		switch {
		case m.noTLS():
			return []check.Result{check.SkipR(m.target, "The service does not offer STARTTLS, see NET-MAIL-005 and NET-MAIL-010")}
		case m.err != nil:
			return []check.Result{check.IncompleteR(m.target, "No TLS handshake succeeded, so nothing could be judged", m.err.Error())}
		}
		return []check.Result{judge(ctx, m)}
	}
}

// oldMailTLS judges TLS 1.0 and 1.1. A service that speaks nothing newer has
// failed the first handshake, and the old versions are still tried.
func oldMailTLS(ctx context.Context, m mailSession) []check.Result {
	if m.err != nil && !errors.Is(m.err, sys.ErrNoHandshake) {
		if r := judgeOldTLS(ctx, m.target, m.probe); r.Status == check.Fail {
			return []check.Result{r}
		}
	}
	return overTLS(func(ctx context.Context, m mailSession) check.Result { return judgeOldTLS(ctx, m.target, m.probe) })(ctx, m)
}

func mailExpiry(_ context.Context, m mailSession) check.Result {
	if m.info.NotAfter.IsZero() {
		return check.IncompleteR(m.target, "The service sent no certificate that could be read")
	}
	return judgeExpiry(m.target, m.info.TLSInfo)
}

func mailKey(_ context.Context, m mailSession) check.Result {
	return judgeKey(m.target, m.info.TLSInfo)
}

// clearLogin judges a service that people log in to: it must offer TLS.
func clearLogin(_ context.Context, m mailSession) []check.Result {
	one := func(r check.Result) []check.Result { return []check.Result{r} }
	switch {
	case !m.noTLS() && errors.Is(m.err, sys.ErrNoHandshake):
		return one(check.IncompleteR(m.target, "The service did not get as far as a TLS handshake", m.err.Error()))
	case !m.noTLS(): // it accepted STARTTLS; the other checks judge the handshake
		return one(check.PassR(m.target, "The service offers STARTTLS"))
	case m.info.Login == sys.LoginRefused && m.port == 25:
		return one(check.PassR(m.target, "The service offers no login, so no password is sent to it; see NET-MAIL-010 for its missing TLS"))
	case m.info.Login == sys.LoginRefused:
		return one(check.PassR(m.target, "The service offers neither TLS nor a login"))
	case m.info.Login == sys.LoginOffered:
		return one(check.FailR(m.target, "Login is offered and STARTTLS is not, so a password and the mail travel in clear text",
			"asked at 127.0.0.1; Dovecot can offer a clear text login to the machine itself only, and then nobody else can log in at all"))
	}
	return one(check.IncompleteR(m.target, "The service does not offer STARTTLS, and its greeting does not say whether it allows a login"))
}

// weakestSuites are the RC4 and 3DES suites of weakTLS12Suites.
func weakestSuites() (out []uint16) {
	for _, id := range weakTLS12Suites {
		if n := tls.CipherSuiteName(id); strings.Contains(n, "RC4") || strings.Contains(n, "3DES") {
			out = append(out, id)
		}
	}
	return out
}

// relayTLS judges port 25, where one mail server talks to another.
func relayTLS(ctx context.Context, m mailSession) []check.Result {
	if m.noTLS() {
		return []check.Result{check.FailR(m.target, "STARTTLS is not offered, so mail from other servers arrives in clear text")}
	}
	out := oldMailTLS(ctx, m)
	if m.err != nil {
		return out
	}
	return append(out, judgeWeakSuites(ctx, m.target, m.probe, weakestSuites()), mailExpiry(ctx, m), mailKey(ctx, m))
}

func init() {
	std := func(cwe ...string) check.Standards {
		return check.Standards{CWE: cwe, OWASP: []string{"A04:2025"}, NIST: []string{"SC-8", "SC-13"}, CISTopic: "Mail transport encryption"}
	}
	check.Register(&check.Check{
		ID: "NET-MAIL-005", Title: "Mail Login Offered Without TLS", Domain: check.DomainNetwork, Severity: check.High, Category: check.CatCrypto, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
		Summary:   "A mail service that accepts connections from the network (port 25, 587, 143 or 110) offers a login but no STARTTLS.",
		Rationale: "Without TLS the mail program sends the user name and password, and then all mail, in clear text. Anyone on the path can read them, log in as that user and send mail in that name. RFC 8314 asks providers to end clear text access to mail.",
		Detection: "Looks at ports 587, 143, 110 and 25. " + mailProbeText + "Fails when the service does not offer STARTTLS or STLS and offers a login: an AUTH line in the answer to EHLO, an IMAP greeting whose capability list lacks LOGINDISABLED, or any POP3 service, which has no use without a login. An IMAP service that refuses STARTTLS and lists no capabilities in its greeting gives Incomplete. Some services, Dovecot among them, allow a clear text login only from the machine itself; without TLS nobody else can then log in at all, so the port should be closed or given TLS. Whether a login is also allowed before STARTTLS where TLS is offered is not judged here, see NET-DB-013 and NET-MAIL-004.",
		Fix:       "Offer TLS and allow a login only after it. Postfix: set smtpd_tls_chain_files (or smtpd_tls_cert_file and smtpd_tls_key_file) and smtpd_tls_auth_only = yes in main.cf, and -o smtpd_tls_security_level=encrypt for the submission service in master.cf, then postfix reload. Exim: set tls_certificate, tls_privatekey, tls_advertise_hosts = * and auth_advertise_hosts = ${if eq{$tls_in_cipher}{}{}{*}}, then test the configuration with  exim -bV  and restart exim. Dovecot: set ssl = required and the certificate (ssl_server_cert_file and ssl_server_key_file from version 2.4, ssl_cert = </path/to/fullchain.pem and ssl_key = </path/to/key.pem, with the < sign, before), then run  doveconf -n  to test the configuration and  doveadm reload. Where all mail programs can use them, prefer ports 465, 993 and 995, which use TLS from the start, and close 143 and 110. Caution: programs set to no encryption stop connecting, so tell their users first.",
		Verify:    "openssl s_client -starttls smtp -connect 127.0.0.1:587 </dev/null  (use imap with port 143 and pop3 with port 110) shows the certificate of the service.",
		Refs:      []check.Ref{refRFC8314, refRFC3207, {Title: "RFC 2595, Using TLS with IMAP, POP3 and ACAP", URL: "https://www.rfc-editor.org/rfc/rfc2595.html"}, {Title: "RFC 9051, Internet Message Access Protocol (IMAP) Version 4rev2", URL: "https://www.rfc-editor.org/rfc/rfc9051.html"}, refPostfixTLS, refEximTLS, refDovecotSSL},
		Standards: check.Standards{CWE: []string{"CWE-319", "CWE-523"}, OWASP: []string{"A04:2025"}, ASVS: []string{"12.3.1"}, NIST: []string{"SC-8", "IA-5"}, CISTopic: "Mail access encryption"},
		Run:       mailRun(append([]int{25}, mailLoginPorts...), clearLogin),
	})
	check.Register(&check.Check{
		ID: "NET-MAIL-006", Title: "Mail Service Accepts TLS 1.0 or 1.1", Domain: check.DomainNetwork, Severity: check.Medium, Category: check.CatCrypto, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "A mail service on port 587, 143 or 110 completes a TLS 1.0 or 1.1 handshake after STARTTLS.",
		Rationale: "RFC 8996 deprecates TLS 1.0 and 1.1, and RFC 9325 says they must not be negotiated. They rely on old constructions such as SHA-1 in the handshake. Mail programs in use today speak TLS 1.2 or newer.",
		Detection: "Looks at ports 587, 143 and 110. " + mailProbeText + "Then offers TLS 1.0 only and TLS 1.1 only, each on a new connection, with every older cipher suite the Go TLS library implements. A completed handshake fails the check. Port 25 is judged by NET-MAIL-010, and ports 465, 993 and 995 by NET-TLS-001.",
		Fix:       "Postfix: set smtpd_tls_mandatory_protocols = >=TLSv1.2 and smtpd_tls_protocols = >=TLSv1.2 in main.cf (before version 3.6: !SSLv2, !SSLv3, !TLSv1, !TLSv1.1), then postfix reload. Exim built with OpenSSL: openssl_options = +no_sslv2 +no_sslv3 +no_tlsv1 +no_tlsv1_1 ; Exim built with GnuTLS, as on Debian and Ubuntu: tls_require_ciphers = NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2 ; then test the configuration with  exim -bV  and restart exim. Dovecot: ssl_min_protocol = TLSv1.2, then run  doveconf -n  to test the configuration and  doveadm reload. Caution: very old mail programs and devices such as scanners stop connecting.",
		Verify:    "openssl s_client -starttls imap -connect 127.0.0.1:143 -tls1_1 -cipher 'ALL:@SECLEVEL=0' </dev/null  (smtp with port 587, pop3 with port 110) should fail to connect. Without that cipher list a current openssl refuses TLS 1.1 itself and proves nothing.",
		Refs:      []check.Ref{refRFC8996, refRFC9325, refRFC8314, refPostfixConf, refEximTLS, refDovecotSSL},
		Standards: std("CWE-326", "CWE-327"),
		Run:       mailRun(mailLoginPorts, oldMailTLS),
	})
	check.Register(&check.Check{
		ID: "NET-MAIL-007", Title: "Mail Service Accepts Weak TLS 1.2 Cipher Suites", Domain: check.DomainNetwork, Severity: check.Medium, Category: check.CatCrypto, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
		Summary:   "A mail service on port 587, 143 or 110 accepts an RC4, 3DES or CBC with SHA-1 cipher suite, or one without forward secrecy, after STARTTLS.",
		Rationale: "These suites lack modern authenticated encryption. With RSA key exchange, anyone who records the traffic today and obtains the server's key later can read all of it, including the password. RFC 9325 advises against them.",
		Detection: "Looks at ports 587, 143 and 110. " + mailProbeText + "Then offers one weak TLS 1.2 suite at a time, each on a new connection: the same list as NET-TLS-004, with the same limits (NULL, EXPORT, anonymous and DHE suites cannot be offered). A completed handshake fails the check.",
		Fix:       "Postfix: for the submission service in master.cf add  -o smtpd_tls_exclude_ciphers=aNULL,RC4,3DES,kRSA,SHA1  and leave port 25 as it is, then postfix reload. Exim built with OpenSSL: tls_require_ciphers = ECDHE+AESGCM:ECDHE+CHACHA20 ; built with GnuTLS: add  :-RSA:-SHA1  to the priority string of NET-MAIL-006; then test the configuration with  exim -bV  and restart exim. These Exim settings also apply to port 25 unless they are made conditional on $received_port. Dovecot: ssl_cipher_list = ECDHE+AESGCM:ECDHE+CHACHA20 , then run  doveconf -n  to test the configuration and  doveadm reload. Caution: very old mail programs stop connecting.",
		Verify:    "openssl s_client -starttls smtp -connect 127.0.0.1:587 -tls1_2 -cipher AES128-SHA </dev/null  should fail to connect.",
		Refs:      []check.Ref{refRFC9325, refNISTTLSMail, refPostfixConf, refEximTLS, refDovecotSSL},
		Standards: std("CWE-326", "CWE-327"),
		Run: mailRun(mailLoginPorts, overTLS(func(ctx context.Context, m mailSession) check.Result {
			return judgeWeakSuites(ctx, m.target, m.probe, weakTLS12Suites)
		})),
	})
	check.Register(&check.Check{
		ID: "NET-MAIL-008", Title: "Mail Service Certificate Expired or Expiring Soon", Domain: check.DomainNetwork, Severity: check.Medium, Category: check.CatCrypto, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L",
		Summary:   "The certificate a mail service presents after STARTTLS on port 587, 143 or 110 has expired or is about to.",
		Rationale: "Mail programs refuse an expired certificate or show a warning. People who learn to accept that warning will also accept the certificate of someone who intercepts the connection. A renewed certificate is often in place for the website while the mail service still holds the old one in memory.",
		Detection: "Looks at ports 587, 143 and 110. " + mailProbeText + "Reads the dates of the leaf certificate and applies the rule of NET-TLS-002: expired fails, and so does a remaining lifetime under one third of the total or under 21 days, whichever is smaller. A self-signed certificate or one for another name is not judged, because the name that mail programs use is not known to OpenVAPT.",
		Fix:       "Renew the certificate and reload the mail service after each renewal, for example with a certbot deploy hook that runs  postfix reload  or  doveadm reload , or restarts Exim.",
		Verify:    "echo | openssl s_client -starttls imap -connect 127.0.0.1:143 2>/dev/null | openssl x509 -noout -enddate",
		Refs:      []check.Ref{refRFC8314, {Title: "Let's Encrypt, certificate lifetimes and renewal", URL: "https://letsencrypt.org/docs/faq/"}, refPostfixTLS, refDovecotSSL},
		Standards: check.Standards{CWE: []string{"CWE-298"}, OWASP: []string{"A04:2025"}, NIST: []string{"SC-12", "SC-17"}, CISTopic: "Certificate validity"},
		Run:       mailRun(mailLoginPorts, overTLS(mailExpiry)),
	})
	check.Register(&check.Check{
		ID: "NET-MAIL-009", Title: "Mail Service Certificate Key Too Small", Domain: check.DomainNetwork, Severity: check.Medium, Category: check.CatCrypto, Effort: check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
		Summary:   "The certificate of a mail service on port 587, 143 or 110 uses an RSA key below 2048 bits or an elliptic curve below 256 bits.",
		Rationale: "A key this small gives less strength than NIST accepts, and whoever recovers it can pose as the mail service. Certificates that a mail package created at installation years ago are a common case.",
		Detection: "Looks at ports 587, 143 and 110. " + mailProbeText + "Measures the public key of the leaf certificate.",
		Fix:       "Issue a new certificate with an RSA key of 2048 bits or more, or an elliptic curve key of 256 bits or more, name it in the mail service's configuration (Postfix smtpd_tls_chain_files, Exim tls_certificate and tls_privatekey, Dovecot ssl_server_cert_file and ssl_server_key_file, or ssl_cert and ssl_key with a < sign before the path in versions before 2.4) and reload the service.",
		Verify:    "echo | openssl s_client -starttls smtp -connect 127.0.0.1:587 2>/dev/null | openssl x509 -noout -text | grep Public-Key",
		Refs:      []check.Ref{refNISTKey, refRFC9325, refPostfixTLS, refEximTLS, refDovecotSSL},
		Standards: check.Standards{CWE: []string{"CWE-326"}, OWASP: []string{"A04:2025"}, NIST: []string{"SC-12", "SC-13"}, CISTopic: "Certificate key strength"},
		Run:       mailRun(mailLoginPorts, overTLS(mailKey)),
	})
	check.Register(&check.Check{
		ID: "NET-MAIL-010", Title: "Mail From Other Servers Has No or Outdated TLS", Domain: check.DomainNetwork, Severity: check.Low, Category: check.CatCrypto, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Summary:   "The SMTP service on port 25 offers no STARTTLS, or offers it with TLS 1.0 or 1.1, RC4 or 3DES, an expired certificate or a key that is too small.",
		Rationale: "Without STARTTLS every message from another mail server crosses the network in clear text. Between mail servers TLS is opportunistic: the sender uses it when it is offered, mostly without checking the certificate, and otherwise sends in clear text. So this protects against someone who listens, not against someone who changes the traffic, and outdated TLS is still better than none (RFC 9325, section 5.2). That is why the severity is Low.",
		Detection: "Looks at port 25. " + mailProbeText + "Fails when STARTTLS is not offered, when TLS 1.0 or 1.1 or an RC4 or 3DES suite is accepted, when the certificate has expired or is about to (rule of NET-TLS-002; servers that follow MTA-STS refuse it), or when its key is too small. Other older suites are not judged on this port, because refusing them can make an old sender fall back to clear text.",
		Fix:       "Postfix: set smtpd_tls_security_level = may and smtpd_tls_chain_files (or smtpd_tls_cert_file and smtpd_tls_key_file), smtpd_tls_protocols = >=TLSv1.2 and smtpd_tls_exclude_ciphers = aNULL, RC4, 3DES in main.cf, then postfix reload. Exim: set tls_certificate, tls_privatekey and tls_advertise_hosts = * and the version limits of NET-MAIL-006, then test the configuration with  exim -bV  and restart exim. Do not require TLS on port 25 of a public mail server: RFC 3207 forbids it, because mail from servers without TLS would be lost. Caution: an old server that only speaks TLS 1.0 will then send in clear text or not at all, so look at the TLS versions in the mail log first.",
		Verify:    "openssl s_client -starttls smtp -connect 127.0.0.1:25 </dev/null  shows the certificate and TLS 1.2 or 1.3, and the same command with  -tls1_1 -cipher 'ALL:@SECLEVEL=0'  fails. Without that cipher list a current openssl refuses TLS 1.1 itself and proves nothing.",
		Refs:      []check.Ref{refRFC3207, refRFC9325, refRFC8996, {Title: "RFC 7435, Opportunistic Security: Some Protection Most of the Time", URL: "https://www.rfc-editor.org/rfc/rfc7435.html"}, {Title: "RFC 8461, SMTP MTA Strict Transport Security (MTA-STS)", URL: "https://www.rfc-editor.org/rfc/rfc8461.html"}, refPostfixTLS, refEximTLS},
		Standards: std("CWE-319", "CWE-327"),
		Run:       mailRun([]int{25}, relayTLS),
	})
}
