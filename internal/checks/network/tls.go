package network

import (
	"context"
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

var refTLS = []check.Ref{
	{Title: "RFC 8996, Deprecating TLS 1.0 and TLS 1.1", URL: "https://www.rfc-editor.org/rfc/rfc8996.html"},
	{Title: "NIST SP 800-52 Rev. 2, Guidelines for TLS Implementations", URL: "https://csrc.nist.gov/pubs/sp/800/52/r2/final"},
	{Title: "Mozilla Server Side TLS guidelines", URL: "https://wiki.mozilla.org/Security/Server_Side_TLS"},
}

// tlsTargets returns (port, SNI name) pairs: port 443 for every site name
// served over TLS there, every other port a site's own configuration serves
// over https, plus other common TLS ports that are listening, using the first
// vhost name. A name that is only served over plain HTTP is not tried on 443,
// where another site's certificate would answer for it.
func tlsTargets(s sys.System) [][2]string {
	ls, _ := collect.Listeners(s)
	var out [][2]string
	seen := map[[2]string]bool{}
	add := func(port, name string) {
		if k := [2]string{port, name}; !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if collect.ListensOn(ls, 443) {
		for _, v := range collect.TLSNames(s) {
			add("443", v)
		}
		if len(out) == 0 {
			add("443", "localhost")
		}
	}
	for _, t := range collect.WebTargets(s) {
		if t.Scheme == "https" && t.OffLoopback && !collect.OffLoopback(s, t.Name, t.Port) {
			add(t.Port, t.Name+collect.OtherAddress)
		}
	}
	covered := map[string]bool{}
	for _, t := range webTLSTargets(s) {
		if p, _ := strconv.Atoi(t[0]); t[0] != "443" && collect.ListensOn(ls, p) {
			add(t[0], t[1])
			covered[t[0]] = true
		}
	}
	name := firstSiteName(s)
	for _, p := range []int{465, 993, 995, 8443, 10000} {
		if collect.ListensOn(ls, p) && !covered[fmt.Sprint(p)] {
			add(fmt.Sprint(p), name)
		}
	}
	return out
}

// firstSiteName is the name asked for on ports that no site configuration
// names, such as the mail ports.
func firstSiteName(s sys.System) string {
	if vh := collect.VHosts(s); len(vh) > 0 {
		return vh[0]
	}
	return "localhost"
}

// handshake performs one ordinary TLS handshake with a (port, name) pair.
// It connects to nothing when another site would answer on loopback.
func handshake(ctx context.Context, s sys.System, t [2]string) (sys.TLSInfo, error) {
	if strings.HasSuffix(t[1], collect.OtherAddress) || collect.OffLoopback(s, t[1], t[0]) {
		return sys.TLSInfo{}, collect.ErrOffLoopback
	}
	return s.TLS(ctx, t[0], t[1], tls.VersionTLS12, tls.VersionTLS13)
}

// tlsProbe makes one handshake with a service, limited to a version range
// and, when suites are given, to those cipher suites.
type tlsProbe func(ctx context.Context, minV, maxV uint16, suites ...uint16) (sys.TLSInfo, error)

// implicitTLS probes a service that speaks TLS from the first byte.
func implicitTLS(s sys.System, t [2]string) tlsProbe {
	return func(ctx context.Context, minV, maxV uint16, suites ...uint16) (sys.TLSInfo, error) {
		if len(suites) > 0 {
			return s.TLSWithCiphers(ctx, t[0], t[1], suites)
		}
		return s.TLS(ctx, t[0], t[1], minV, maxV)
	}
}

// judgeOldTLS tries TLS 1.0 and 1.1 on a service that completed a handshake
// with a newer version.
func judgeOldTLS(ctx context.Context, target string, probe tlsProbe) check.Result {
	var weak []string
	uncertain := false
	for _, v := range []struct {
		n string
		v uint16
	}{{"TLS 1.0", tls.VersionTLS10}, {"TLS 1.1", tls.VersionTLS11}} {
		if _, err := probe(ctx, v.v, v.v); err == nil {
			weak = append(weak, v.n+" accepted")
		} else if ctx.Err() != nil || probeInconclusive(err) {
			uncertain = true
		}
	}
	if len(weak) > 0 {
		return check.FailR(target, "Deprecated TLS versions accepted", weak...)
	}
	if uncertain {
		return check.IncompleteR(target, "A legacy TLS probe ended without a protocol-rejection result")
	}
	return check.PassR(target, "TLS 1.0 and 1.1 refused")
}

// judgeExpiry judges the validity dates of a leaf certificate.
func judgeExpiry(target string, info sys.TLSInfo) check.Result {
	left := time.Until(info.NotAfter)
	window := certExpiryWindow(info.NotBefore, info.NotAfter)
	ev := []string{"notAfter " + info.NotAfter.UTC().Format("2006-01-02 15:04 UTC")}
	if !info.NotBefore.IsZero() {
		ev = append(ev, "notBefore "+info.NotBefore.UTC().Format("2006-01-02 15:04 UTC"), "total lifetime "+lifetime(info.NotAfter.Sub(info.NotBefore)))
	}
	ev = append(ev, "warning window "+lifetime(window)+" (one third of the lifetime, at most 21 days)")
	switch {
	case left < 0:
		return check.FailR(target, "Certificate has expired", ev...)
	case left < window:
		return check.FailR(target, "Certificate expires in "+lifetime(left), ev...)
	}
	return check.PassR(target, "Certificate valid for "+lifetime(left)+" more", ev...)
}

// withGaps adds what the web server configuration hides from the TLS checks.
// A Skip for "nothing found" is dropped then, because something was found.
func withGaps(run func(context.Context, sys.System) []check.Result) func(context.Context, sys.System) []check.Result {
	return func(ctx context.Context, s sys.System) []check.Result {
		out := run(ctx, s)
		gaps := collect.WebGaps(s)
		if len(gaps) > 0 && len(out) == 1 && out[0].Status == check.Skip {
			out = nil
		}
		for _, g := range gaps {
			out = append(out, check.IncompleteR("web server configuration", g))
		}
		return out
	}
}

// webTLSTargets returns the (port, name) pairs the local web server
// configuration serves over https.
func webTLSTargets(s sys.System) [][2]string {
	var out [][2]string
	for _, t := range collect.WebTargets(s) {
		if t.Scheme == "https" {
			out = append(out, [2]string{t.Port, t.Name})
		}
	}
	return out
}

// isWebTLSTarget reports whether a (port, name) pair is an https site from
// the web server configuration (port 443 for every site name, or the port
// the site's own configuration names).
func isWebTLSTarget(s sys.System, t [2]string) bool {
	if t[1] == "localhost" {
		return false
	}
	if t[0] == "443" || strings.HasSuffix(t[1], collect.OtherAddress) {
		return true
	}
	for _, w := range webTLSTargets(s) {
		if w == t {
			return true
		}
	}
	return false
}

// certExpiryWindow is the remaining lifetime below which a certificate is
// reported as expiring soon: one third of its total lifetime, and never more
// than 21 days. A 90 day or longer certificate keeps the 21 day warning; a
// 47 day certificate warns under about 15 days and a 6 day certificate under
// 2 days, so short-lived certificates that renew on schedule do not fail for
// their whole life. A certificate whose start date is unknown uses 21 days.
func certExpiryWindow(notBefore, notAfter time.Time) time.Duration {
	const max = 21 * 24 * time.Hour
	if notBefore.IsZero() || !notAfter.After(notBefore) {
		return max
	}
	if third := notAfter.Sub(notBefore) / 3; third < max {
		return third
	}
	return max
}

// lifetime prints a duration in days, or in hours under two days.
func lifetime(d time.Duration) string {
	if d < 48*time.Hour {
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

func init() {
	check.Register(&check.Check{
		ID:        "NET-TLS-001",
		Title:     "Deprecated TLS 1.0 or 1.1 Accepted",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "Checks whether local TLS services still accept TLS 1.0 or TLS 1.1.",
		Rationale: "TLS 1.0 and 1.1 were formally deprecated by RFC 8996 in 2021. They rely on outdated constructions (e.g. SHA-1 in the handshake) and fail PCI DSS and most compliance baselines.",
		Detection: "For each local TLS port and site name, attempts a handshake with 127.0.0.1 limited to TLS 1.0 only, then TLS 1.1 only. A completed handshake fails the check. Each of those two probes offers every older cipher suite the Go TLS library still implements, including RSA key exchange, 3DES, RC4 and CBC with SHA-1, which the library leaves out by default, so a server that speaks an old protocol only with those suites is not read as refusing it. Export-grade, NULL and anonymous suites are not implemented by the library and cannot be offered: a server that accepts TLS 1.0 or 1.1 only with such a suite is reported as refusing them, and needs a dedicated TLS scanner to find.",
		Fix:       "Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3 . nginx: ssl_protocols TLSv1.2 TLSv1.3; . Postfix/Dovecot: set the minimum protocol to TLSv1.2. Reload the service afterwards.",
		Verify:    "openssl s_client -connect 127.0.0.1:443 -tls1_1 -cipher 'ALL:@SECLEVEL=0' </dev/null  should fail to connect. Without that cipher list a current openssl refuses TLS 1.1 itself and proves nothing.",
		Refs:      refTLS,
		Standards: check.Standards{CWE: []string{"CWE-326", "CWE-327"}, OWASP: []string{"A04:2025"}, WSTG: []string{"WSTG-CRYP-01"}, ASVS: []string{"12.1.1"}, NIST: []string{"SC-8", "SC-13"}, CISTopic: "TLS protocol versions"},
		Run: withGaps(func(ctx context.Context, s sys.System) []check.Result {
			targets := tlsTargets(s)
			if len(targets) == 0 {
				return []check.Result{check.SkipR("tls", "No local TLS services found")}
			}
			var out []check.Result
			for _, t := range targets {
				target := t[1] + " on port " + t[0]
				if _, err := handshake(ctx, s, t); err != nil {
					out = append(out, check.IncompleteR(target, "Modern TLS handshake failed, so legacy protocol rejection could not be verified", err.Error()))
					continue
				}
				out = append(out, judgeOldTLS(ctx, target, implicitTLS(s, t)))
			}
			return out
		}),
	})

	check.Register(&check.Check{
		ID:        "NET-TLS-002",
		Title:     "TLS Certificate Expired or Expiring Soon",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L",
		Summary:   "Checks the expiry date of the certificate each local TLS service presents.",
		Rationale: "An expired certificate breaks the site for visitors and trains users to click through warnings, which is exactly what an attacker needs for interception.",
		Detection: "Performs a normal handshake with 127.0.0.1 using each site name as SNI and reads the leaf certificate's NotBefore and NotAfter dates. Expired fails. A certificate also fails when its remaining lifetime is under one third of its total lifetime or under 21 days, whichever is smaller: 21 days for a certificate of 63 days or longer, about 15 days for a 47 day certificate and 2 days for a 6 day certificate. A certificate whose start date cannot be read is judged with the 21 day rule.",
		Fix:       "Renew the certificate (certbot renew, or your provider's process) and make sure renewal is automated (systemctl list-timers | grep certbot).",
		Verify:    "echo | openssl s_client -connect 127.0.0.1:443 -servername <site> 2>/dev/null | openssl x509 -noout -enddate",
		Refs:      append([]check.Ref{{Title: "Let's Encrypt, certificate lifetimes and renewal", URL: "https://letsencrypt.org/docs/faq/"}}, refTLS[1]),
		Standards: check.Standards{CWE: []string{"CWE-298"}, OWASP: []string{"A04:2025"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-12", "SC-17"}, CISTopic: "Certificate validity"},
		Run: withGaps(func(ctx context.Context, s sys.System) []check.Result {
			targets := tlsTargets(s)
			if len(targets) == 0 {
				return []check.Result{check.SkipR("tls", "No local TLS services found")}
			}
			var out []check.Result
			for _, t := range targets {
				target := t[1] + " on port " + t[0]
				info, err := handshake(ctx, s, t)
				if err != nil {
					out = append(out, check.IncompleteR(target, "The certificate could not be read, so it was not assessed", err.Error()))
					continue
				}
				if info.NotAfter.IsZero() {
					continue
				}
				out = append(out, judgeExpiry(target, info))
			}
			if len(out) == 0 {
				return []check.Result{check.SkipR("tls", "No certificate could be read")}
			}
			return out
		}),
	})

	check.Register(&check.Check{
		ID:        "NET-TLS-003",
		Title:     "Self-Signed or Mismatched TLS Certificate",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
		Summary:   "Checks whether each site presents a self-signed certificate, or one that does not cover its name.",
		Rationale: "Browsers reject these certificates, so visitors either leave or learn to ignore warnings, which removes protection against interception.",
		Detection: "Reads the leaf certificate from a loopback handshake per site name. Issuer equal to subject means self-signed; the site name must appear in the certificate's DNS names (wildcards honoured).",
		Fix:       "Issue a certificate from a public CA covering every site name, for example with certbot --apache or certbot --nginx -d example.com -d www.example.com.",
		Verify:    "openssl s_client -connect 127.0.0.1:443 -servername <site> </dev/null | openssl x509 -noout -subject -issuer -ext subjectAltName",
		Refs:      append([]check.Ref{{Title: "RFC 9525, Service Identity in TLS", URL: "https://www.rfc-editor.org/rfc/rfc9525.html"}}, refTLS[1]),
		Standards: check.Standards{CWE: []string{"CWE-295", "CWE-297"}, OWASP: []string{"A04:2025", "A07:2025"}, WSTG: []string{"WSTG-CRYP-01"}, ASVS: []string{"12.2.2"}, NIST: []string{"SC-17"}, CISTopic: "Certificate trust"},
		Run: withGaps(func(ctx context.Context, s sys.System) []check.Result {
			var out []check.Result
			for _, t := range tlsTargets(s) {
				if !isWebTLSTarget(s, t) {
					continue
				}
				name := t[1]
				if t[0] != "443" {
					name += " on port " + t[0]
				}
				info, err := handshake(ctx, s, t)
				if err != nil {
					out = append(out, check.IncompleteR(name, "The certificate could not be read, so it was not assessed", err.Error()))
					continue
				}
				if info.NotAfter.IsZero() {
					continue
				}
				switch {
				case info.SelfSigned:
					out = append(out, check.FailR(name, "Certificate is self-signed", "subject "+info.Subject))
				case !covers(info.DNSNames, t[1]):
					out = append(out, check.FailR(name, "Certificate does not cover this site name", fmt.Sprintf("names %v", info.DNSNames)))
				case !info.Trusted:
					out = append(out, check.FailR(name, "Certificate chain is not trusted", info.TrustError))
				default:
					out = append(out, check.PassR(name, "Certificate is CA-issued and covers the site name"))
				}
			}
			if len(out) == 0 {
				return []check.Result{check.SkipR("tls", "No HTTPS sites found")}
			}
			return out
		}),
	})
}

func covers(names []string, host string) bool {
	for _, n := range names {
		if n == host {
			return true
		}
		if len(n) > 2 && n[:2] == "*." {
			if i := indexDot(host); i > 0 && host[i:] == n[1:] {
				return true
			}
		}
	}
	return false
}

func indexDot(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			return i
		}
	}
	return -1
}
