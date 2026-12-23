package network

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

func init() {
	check.Register(&check.Check{
		ID:        "NET-TLS-008",
		Title:     "No Post-Quantum Hybrid Key Exchange (X25519MLKEM768)",
		Domain:    check.DomainNetwork,
		Severity:  check.Info,
		Category:  check.CatCrypto,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		Summary:   "A local TLS 1.3 service does not complete a handshake that offers only the hybrid post-quantum key exchange group X25519MLKEM768.",
		Rationale: "Traffic recorded today can be decrypted later if a large quantum computer breaks the elliptic curve key exchange that protected it (harvest now, decrypt later). X25519MLKEM768 combines X25519 with ML-KEM-768 (NIST FIPS 203), so the session key stays protected as long as either part holds. Current browsers and TLS libraries offer it by default. The result is informational: it looks ahead, no attack that works today follows from its absence, and it does not affect the risk summary.",
		Detection: "For each loopback TLS service that negotiates TLS 1.3 in a normal handshake, performs one more TLS 1.3 handshake whose supported groups list holds only X25519MLKEM768 (code point 4588). A completed handshake passes; a refused one is reported. A probe that ends in a timeout or a reset is Incomplete. A service with no working TLS handshake, or one that does not accept TLS 1.3, is skipped (NET-TLS-007 covers TLS 1.3 support). Only this one hybrid group is probed; SecP256r1MLKEM768 and SecP384r1MLKEM1024 are not. Implicit TLS ports only; STARTTLS is out of scope.",
		Fix:       "Use a TLS library with ML-KEM support (OpenSSL 3.5 or newer) and list the hybrid group first, keeping classical groups after it for clients that do not support the hybrid. nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; . Apache: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1 . Reload the service afterwards.",
		Verify:    "With OpenSSL 3.5 or newer: openssl s_client -connect 127.0.0.1:443 -groups X25519MLKEM768 </dev/null  should complete the handshake.",
		Refs: []check.Ref{
			{Title: "RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3", URL: "https://www.rfc-editor.org/rfc/rfc10024.html"},
			{Title: "NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard", URL: "https://csrc.nist.gov/pubs/fips/203/final"},
			{Title: "Go standard library, crypto/tls: CurveID X25519MLKEM768", URL: "https://pkg.go.dev/crypto/tls#CurveID"},
		},
		Standards: check.Standards{CWE: []string{"CWE-326", "CWE-327"}, OWASP: []string{"A04:2025"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-8", "SC-13"}, CISTopic: "TLS key exchange"},
		Run: withGaps(func(ctx context.Context, s sys.System) []check.Result {
			targets := tlsTargets(s)
			if len(targets) == 0 {
				return []check.Result{check.SkipR("TLS", "No local implicit TLS service was found")}
			}
			var out []check.Result
			for _, t := range targets {
				target := t[1] + " on port " + t[0]
				info, err := handshake(ctx, s, t)
				if errors.Is(err, collect.ErrOffLoopback) {
					out = append(out, check.IncompleteR(target, "Not assessed: "+err.Error()))
					continue
				}
				if err != nil {
					out = append(out, check.SkipR(target, "No TLS handshake succeeded on this port, so there is no key exchange to assess"))
					continue
				}
				if info.Version < tls.VersionTLS13 {
					out = append(out, check.SkipR(target, "TLS 1.3 is not accepted, and the hybrid group exists only in TLS 1.3 (see NET-TLS-007); negotiated "+tls.VersionName(info.Version)))
					continue
				}
				pq, err := s.TLSWithGroups(ctx, t[0], t[1], []tls.CurveID{tls.X25519MLKEM768})
				switch {
				case err == nil:
					ev := "offered only " + tls.X25519MLKEM768.String()
					if pq.Group != 0 {
						ev += "; negotiated " + pq.Group.String()
					}
					out = append(out, check.PassR(target, "Hybrid post-quantum key exchange X25519MLKEM768 was accepted", ev))
				case ctx.Err() != nil || probeInconclusive(err):
					out = append(out, check.IncompleteR(target, "The X25519MLKEM768 probe ended without an answer from the service", err.Error()))
				default:
					out = append(out, check.FailR(target, "The service refused a TLS 1.3 handshake that offered only X25519MLKEM768", err.Error()))
				}
			}
			return out
		}),
	})
}

// probeInconclusive reports whether a handshake error says nothing about
// what the server supports: a timeout or a reset instead of a TLS alert.
func probeInconclusive(err error) bool {
	if errors.Is(err, sys.ErrNoHandshake) {
		return true
	}
	l := strings.ToLower(err.Error())
	return strings.Contains(l, "timeout") || strings.Contains(l, "connection reset") || strings.Contains(l, "deadline exceeded")
}
