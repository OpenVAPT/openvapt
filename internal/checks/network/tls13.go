package network

import (
	"context"
	"crypto/tls"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func init() {
	check.Register(&check.Check{
		ID:        "NET-TLS-007",
		Title:     "TLS 1.3 Not Supported",
		Domain:    check.DomainNetwork,
		Severity:  check.Low,
		Category:  check.CatCrypto,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Summary:   "A local TLS service does not negotiate TLS 1.3 when a client offers it.",
		Rationale: "TLS 1.3 removes the legacy key exchanges and cipher modes that most TLS attacks relied on, encrypts more of the handshake and always gives forward secrecy. A service limited to TLS 1.2 depends on its cipher list being kept right by hand. NIST SP 800-52 Rev. 2 asks servers to support TLS 1.3.",
		Detection: "Completes one handshake with each loopback TLS service, offering TLS 1.2 and TLS 1.3. A server that supports TLS 1.3 selects it, so a handshake that ends on TLS 1.2 fails the check. A failed handshake is Incomplete. Implicit TLS ports only; STARTTLS is out of scope.",
		Fix:       "Enable TLS 1.3 next to TLS 1.2. Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3 . nginx: ssl_protocols TLSv1.2 TLSv1.3; . This needs OpenSSL 1.1.1 or newer, so an old operating system release may need an upgrade first. Reload the service afterwards.",
		Verify:    "openssl s_client -connect 127.0.0.1:443 -tls1_3 </dev/null  should complete and print  TLSv1.3 .",
		Refs: []check.Ref{
			{Title: "RFC 8446, The Transport Layer Security (TLS) Protocol Version 1.3", URL: "https://www.rfc-editor.org/rfc/rfc8446.html"},
			{Title: "NIST SP 800-52 Rev. 2, Guidelines for TLS Implementations", URL: "https://csrc.nist.gov/pubs/sp/800/52/r2/final"},
		},
		Standards: check.Standards{CWE: []string{"CWE-326", "CWE-327"}, OWASP: []string{"A04:2025"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-8", "SC-13"}, CISTopic: "TLS protocol versions"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			targets := tlsTargets(s)
			if len(targets) == 0 {
				return []check.Result{check.SkipR("TLS", "No local implicit TLS service was found")}
			}
			var out []check.Result
			for _, t := range targets {
				target := t[1] + " on port " + t[0]
				info, err := s.TLS(ctx, t[0], t[1], tls.VersionTLS12, tls.VersionTLS13)
				switch {
				case err != nil:
					out = append(out, check.IncompleteR(target, "No TLS handshake succeeded, so TLS 1.3 support could not be verified", err.Error()))
				case info.Version >= tls.VersionTLS13:
					out = append(out, check.PassR(target, "TLS 1.3 was negotiated"))
				default:
					out = append(out, check.FailR(target, "TLS 1.3 was offered but the service chose an older version", "negotiated "+tls.VersionName(info.Version)))
				}
			}
			return out
		},
	})
}
