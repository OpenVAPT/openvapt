package host

import (
	"context"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// weakSSH lists algorithm name fragments considered weak. Sources: RFC 9142
// (key exchange), RFC 8758 (RC4 deprecated), and the OpenSSH release notes
// that removed or disabled these algorithms by default.
var weakSSH = []string{"cbc", "arcfour", "3des", "blowfish", "hmac-md5", "hmac-sha1", "umac-64",
	"diffie-hellman-group1-", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "ssh-dss"}

// sshRSASHA1 reports the SHA-1 based RSA signature algorithm "ssh-rsa"
// (and its certificate form), disabled by default since OpenSSH 8.8.
func sshRSASHA1(alg string) bool {
	return alg == "ssh-rsa" || alg == "ssh-rsa-cert-v01@openssh.com"
}

// sshDefaultWeakMAC reports the SHA-1 and 64-bit tag MACs that the upstream
// OpenSSH default MACs list still contains (sshd_config(5)): hmac-sha1,
// hmac-sha1-etm, umac-64 and umac-64-etm. They are reported like any other
// weak algorithm, with a note that deleting custom lines does not remove
// them.
func sshDefaultWeakMAC(alg string) bool {
	return strings.HasPrefix(alg, "hmac-sha1") && !strings.Contains(alg, "-96") || strings.HasPrefix(alg, "umac-64")
}

func init() {
	check.Register(&check.Check{
		ID:        "HOST-SSH-004",
		Title:     "SSH Offers Weak Cryptography",
		Domain:    check.DomainHost,
		Severity:  check.Medium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "Checks the SSH ciphers, MACs, key exchange and host key algorithms for outdated choices.",
		Rationale: "CBC-mode ciphers, RC4, MD5/SHA-1 MACs and 1024-bit Diffie-Hellman have known practical weaknesses. Offering them lets a network attacker downgrade or weaken the session.",
		Detection: "Reads ciphers, macs, kexalgorithms, hostkeyalgorithms, pubkeyacceptedalgorithms and casignaturealgorithms from sshd -T and flags any algorithm whose name contains a known-weak fragment, plus the SHA-1 based ssh-rsa signature algorithm in the three signature lists. The OpenSSH default MACs list still contains hmac-sha1 and umac-64 (64-bit tags), so a server with no custom MACs line is reported for those two, with a note saying so.",
		Fix:       "Remove the listed algorithms. For ciphers, key exchange and signature algorithms, deleting old custom lines is usually enough on OpenSSH 8.8 and later. For MACs it is not: the default list still offers hmac-sha1 and umac-64, so set an explicit line such as  MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com  (or subtract them with  MACs -hmac-sha1,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-64-etm@openssh.com ). Explicit modern cipher list if wanted:  Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com . Check that your SSH clients support what is left, run  sshd -t , then reload sshd from a second session.",
		Verify:    "sshd -T | grep -Ei '^(ciphers|macs|kexalgorithms)'  should list no cbc, arcfour, md5, sha1 or umac-64 entries;  sshd -T | grep -Ei '^(hostkeyalgorithms|pubkeyacceptedalgorithms|casignaturealgorithms)'  should not list ssh-rsa.",
		Refs: []check.Ref{refSSHDManual,
			{Title: "RFC 9142, Key Exchange Method Updates for SSH", URL: "https://www.rfc-editor.org/rfc/rfc9142.html"},
			{Title: "NIST SP 800-131A Rev. 2, Transitioning Cryptographic Algorithms", URL: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"}},
		Standards: check.Standards{CWE: []string{"CWE-327"}, OWASP: []string{"A04:2025"}, NIST: []string{"SC-8", "SC-13"}, CISTopic: "SSH server configuration: approved ciphers, MACs and KEX"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			cfg, ok := collect.SSHD(ctx, s)
			if !ok {
				return []check.Result{check.SkipR("sshd", "SSH daemon configuration not found")}
			}
			var bad []string
			for _, key := range []string{"ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "casignaturealgorithms"} {
				signing := key != "ciphers" && key != "macs" && key != "kexalgorithms"
				for _, alg := range strings.Split(cfg[key], ",") {
					alg = strings.TrimSpace(alg)
					if alg == "" {
						continue
					}
					if signing && sshRSASHA1(alg) {
						bad = append(bad, key+": "+alg+" (RSA signatures with SHA-1)")
						continue
					}
					for _, w := range weakSSH {
						if strings.Contains(alg, w) {
							note := ""
							if key == "macs" && sshDefaultWeakMAC(alg) {
								note = " (still in the OpenSSH default list; needs an explicit MACs line to remove)"
							}
							bad = append(bad, key+": "+alg+note)
							break
						}
					}
				}
			}
			if len(bad) > 0 {
				return []check.Result{check.FailR("sshd", "Weak SSH algorithms are offered", bad...)}
			}
			if cfg["ciphers"] == "" {
				return []check.Result{check.SkipR("sshd", "Algorithm lists not available (sshd -T not readable); OpenSSH defaults assumed")}
			}
			return []check.Result{check.PassR("sshd", "No weak SSH algorithms offered")}
		},
	})
}
