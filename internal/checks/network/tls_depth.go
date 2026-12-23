package network

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

func init() {
	check.Register(&check.Check{
		ID:        "NET-TLS-004",
		Title:     "Weak TLS 1.2 Cipher Suites Accepted",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		Category:  check.CatCrypto,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
		Summary:   "A local TLS service accepts an RC4, 3DES, or CBC with SHA-1 cipher suite, or one without forward secrecy, under TLS 1.2.",
		Rationale: "Obsolete cipher constructions lack modern authenticated encryption and are prohibited by current TLS hardening guidance. With RSA key exchange the session key is sent encrypted to the server certificate key, so anyone who records traffic today and obtains that key later can read all of it. RFC 9325 advises against these suites for that reason, also when the cipher itself is modern.",
		Detection: "First completes a normal handshake with each loopback TLS service; if that fails the result is Incomplete. It then offers one weak TLS 1.2 suite at a time, for RSA and ECDSA certificates: RC4, 3DES and CBC with SHA-1, with RSA or ECDHE key exchange, and the AES GCM and CBC with SHA-256 suites with RSA key exchange, which have no forward secrecy. A successful handshake proves the weak suite is accepted. Go does not implement NULL, EXPORT, anonymous or DHE suites, nor TLS_RSA_WITH_AES_256_CBC_SHA256, so those cannot be actively offered and remain a documented limitation.",
		Fix:       "Allow only modern AEAD suites with ECDHE key exchange for TLS 1.2 and prefer TLS 1.3. Remove RC4, 3DES, NULL, EXPORT, anonymous, and CBC with SHA-1 suites, and every suite with RSA key exchange (in OpenSSL cipher lists add !kRSA). Caution: very old clients and devices that support only those suites stop connecting; check the access logs for them first.",
		Verify:    "Use an approved local TLS scanner and confirm each prohibited TLS 1.2 suite is rejected. Implicit TLS mail ports 465, 993, and 995 are included; STARTTLS ports are judged by NET-MAIL-007 and NET-MAIL-010.",
		Refs:      append([]check.Ref{{Title: "RFC 9325, Recommendations for Secure Use of TLS and DTLS", URL: "https://www.rfc-editor.org/rfc/rfc9325.html"}}, refTLS...),
		Standards: check.Standards{CWE: []string{"CWE-326", "CWE-327"}, OWASP: []string{"A04:2025"}, WSTG: []string{"WSTG-CRYP-01"}, ASVS: []string{"12.1.2"}, NIST: []string{"SC-8", "SC-13"}},
		Run: withGaps(func(ctx context.Context, s sys.System) []check.Result {
			targets := tlsTargets(s)
			if len(targets) == 0 {
				return []check.Result{check.SkipR("TLS", "No local implicit TLS service was found")}
			}
			var out []check.Result
			for _, t := range targets {
				target := t[1] + " on port " + t[0]
				// Without a working handshake a refused weak suite proves
				// nothing: the port may simply be dead.
				if _, err := handshake(ctx, s, t); err != nil {
					out = append(out, check.IncompleteR(target, "No TLS handshake succeeded, so cipher suite rejection could not be verified", err.Error()))
					continue
				}
				out = append(out, judgeWeakSuites(ctx, target, implicitTLS(s, t), weakTLS12Suites))
			}
			return out
		})})
	check.Register(&check.Check{
		ID:        "NET-TLS-005",
		Title:     "TLS Certificate Public Key Too Small",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		Category:  check.CatCrypto,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
		Summary:   "A TLS leaf certificate uses RSA below 2048 bits or an elliptic curve below 256 bits.",
		Rationale: "Undersized public keys provide inadequate security strength and may permit certificate impersonation as cryptanalytic capability improves.",
		Detection: "Reads the leaf public key from loopback TLS handshakes and measures RSA modulus or elliptic curve size.",
		Fix:       "Replace the certificate and private key with RSA 2048 bits or stronger, or an approved EC key of at least 256 bits.",
		Verify:    "Inspect the renewed leaf certificate key size on ports 443, 465, 993, 995, 8443, and 10000. STARTTLS ports are judged by NET-MAIL-009 and NET-MAIL-010.",
		Refs:      []check.Ref{{Title: "NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths", URL: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"}},
		Standards: check.Standards{CWE: []string{"CWE-326"}, OWASP: []string{"A04:2025"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-12", "SC-13"}},
		Run:       certDepthRun(judgeKey)})
	check.Register(&check.Check{
		ID:        "NET-TLS-006",
		Title:     "SHA-1 Signed TLS Leaf Certificate",
		Domain:    check.DomainNetwork,
		Severity:  check.Medium,
		Category:  check.CatCrypto,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
		Summary:   "A TLS leaf certificate is signed using SHA-1.",
		Rationale: "SHA-1 collision attacks invalidate its use for digital signatures and modern clients reject SHA-1 certificates.",
		Detection: "Reads the leaf certificate signature algorithm from loopback implicit TLS handshakes and flags SHA-1.",
		Fix:       "Reissue the certificate with SHA-256 or stronger and deploy the complete updated chain.",
		Verify:    "Inspect the signature algorithm on each implicit TLS service. STARTTLS is out of scope.",
		Refs:      []check.Ref{{Title: "NIST Transitioning Away from SHA-1", URL: "https://csrc.nist.gov/News/2022/nist-transitioning-away-from-sha-1-for-all-apps"}},
		Standards: check.Standards{CWE: []string{"CWE-327"}, OWASP: []string{"A04:2025"}, WSTG: []string{"WSTG-CRYP-01"}, NIST: []string{"SC-12", "SC-13"}},
		Run: certDepthRun(func(target string, i sys.TLSInfo) check.Result {
			alg := strings.ToLower(i.SignatureAlgorithm)
			if alg == "" {
				return check.IncompleteR(target, noCertMetadata)
			}
			return judgeCert(target, i, strings.Contains(alg, "sha-1") || strings.Contains(alg, "sha1"), "Leaf certificate uses a SHA-1 signature")
		})})
}

// weakTLS12Suites are the RC4, 3DES and CBC with SHA-1 suites, and the
// remaining suites with RSA key exchange (no forward secrecy), that Go's
// crypto/tls can still offer when asked for by id, for servers with an RSA
// or an ECDSA certificate.
var weakTLS12Suites = []uint16{
	tls.TLS_RSA_WITH_RC4_128_SHA,
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
	tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
}

// judgeWeakSuites offers suites one at a time to a service that completed an
// ordinary handshake.
func judgeWeakSuites(ctx context.Context, target string, probe tlsProbe, suites []uint16) check.Result {
	var accepted []string
	uncertain := false
	for _, suite := range suites {
		info, err := probe(ctx, tls.VersionTLS12, tls.VersionTLS12, suite)
		if err == nil {
			accepted = append(accepted, tls.CipherSuiteName(info.Cipher))
		} else if ctx.Err() != nil || probeInconclusive(err) {
			uncertain = true
		}
	}
	if len(accepted) > 0 {
		return check.FailR(target, "Weak TLS 1.2 cipher suite accepted", accepted...)
	}
	if uncertain {
		return check.IncompleteR(target, "A cipher suite probe ended without an answer from the service")
	}
	return check.PassR(target, "Testable weak TLS 1.2 cipher suites were rejected")
}

const noCertMetadata = "Certificate key or signature metadata was unavailable"

// judgeKey judges the size of the public key of a leaf certificate.
func judgeKey(target string, i sys.TLSInfo) check.Result {
	alg := strings.ToLower(i.PublicKeyAlgorithm)
	switch {
	case alg == "ed25519": // one fixed size, which the handshake layer does not report
		return check.PassR(target, "Ed25519 leaf key (fixed size, about 128 bits of strength)")
	case i.PublicKeyBits == 0:
		return check.IncompleteR(target, noCertMetadata)
	}
	small := alg == "rsa" && i.PublicKeyBits < 2048 || (alg == "ecdsa" || strings.Contains(alg, "elliptic")) && i.PublicKeyBits < 256
	return judgeCert(target, i, small, "Leaf certificate public key is too small")
}

func judgeCert(target string, i sys.TLSInfo, bad bool, msg string) check.Result {
	if bad {
		return check.FailR(target, msg, fmt.Sprintf("key %s %d bits, signature %s", i.PublicKeyAlgorithm, i.PublicKeyBits, i.SignatureAlgorithm))
	}
	return check.PassR(target, "Certificate key strength and signature metadata passed this check")
}

func certDepthRun(judge func(target string, i sys.TLSInfo) check.Result) func(context.Context, sys.System) []check.Result {
	return withGaps(func(ctx context.Context, s sys.System) []check.Result {
		targets := tlsTargets(s)
		if len(targets) == 0 {
			return []check.Result{check.SkipR("TLS", "No local implicit TLS service was found")}
		}
		var out []check.Result
		for _, t := range targets {
			target := t[1] + " on port " + t[0]
			i, err := handshake(ctx, s, t)
			if err != nil {
				out = append(out, check.IncompleteR(target, "TLS certificate could not be read"))
				continue
			}
			out = append(out, judge(target, i))
		}
		return out
	})
}
