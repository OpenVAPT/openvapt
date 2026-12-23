package host

import (
	"context"
	"strconv"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

func init() {
	check.Register(&check.Check{
		ID: "HOST-SSH-017", Title: "SSH Login Not Limited to Named Users or Groups", Domain: check.DomainHost,
		Severity: check.Info, Category: check.CatIdentity, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
		Summary:   "Checks whether AllowUsers or AllowGroups names who may log in over SSH.",
		Rationale: "Without a list, every account with a shell and a password or key may log in, including one that a package or a forgotten project created. A short list means a new account gets no remote access until somebody decides that it should. This is advice, not a weakness by itself.",
		Detection: "Reads allowusers and allowgroups from the effective sshd configuration; reports when neither is set. A list that only applies inside a Match block counts as set.",
		Fix:       "Create a group for people who need SSH, add yourself first (usermod -aG sshusers <you>), then set  AllowGroups sshusers  in /etc/ssh/sshd_config, run  sshd -t  and reload sshd. Keep your current session open until a new login works: a wrong list locks everyone out.",
		Verify:    "sshd -T | grep -Ei '^allow(users|groups)'",
		Refs:      []check.Ref{refSSHDManual, refNISTIR7966},
		Standards: check.Standards{CWE: []string{"CWE-1220"}, NIST: []string{"AC-3", "AC-17"}, CISTopic: "SSH server configuration: access is limited to named users or groups"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			cfg, ok := collect.SSHD(ctx, s)
			if !ok {
				return []check.Result{check.SkipR("sshd", "SSH daemon configuration not found")}
			}
			if cfg["allowusers"] == "" && cfg["allowgroups"] == "" {
				return []check.Result{check.FailR("sshd", "Neither AllowUsers nor AllowGroups is set")}
			}
			return []check.Result{check.PassR("sshd", "SSH login is limited to named users or groups")}
		},
	})

	check.Register(&check.Check{
		ID: "HOST-SSH-018", Title: "SSH Accepts Short RSA Keys", Domain: check.DomainHost,
		Severity: check.Low, Category: check.CatCrypto, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Summary:   "Checks that sshd refuses RSA keys shorter than 2048 bits.",
		Rationale: "OpenSSH still accepts RSA keys of 1024 bits unless told otherwise. NIST has not allowed that size for signatures since 2014, because it is within reach of a well-funded attacker. An old key in someone's authorized_keys file keeps working for years without anyone noticing its size.",
		Detection: "Reads requiredrsasize from the effective sshd configuration (sshd -T) and fails below 2048. Skipped when sshd does not report the setting: OpenSSH before 9.1 does not have it, and it cannot be seen when only the configuration files could be read and none sets it.",
		Fix:       "Set  RequiredRSASize 2048  (or 3072) in /etc/ssh/sshd_config, run  sshd -t  and reload sshd. First check that nobody logs in with a shorter key:  ssh-keygen -lf ~/.ssh/authorized_keys  shows the size of each key.",
		Verify:    "sshd -T | grep -i requiredrsasize  prints 2048 or more.",
		Refs:      []check.Ref{refSSHDManual, {Title: "NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths", URL: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"}},
		Standards: check.Standards{CWE: []string{"CWE-326"}, OWASP: []string{"A04:2025"}, NIST: []string{"SC-12", "SC-13"}},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			cfg, ok := collect.SSHD(ctx, s)
			if !ok {
				return []check.Result{check.SkipR("sshd", "SSH daemon configuration not found")}
			}
			v := cfg["requiredrsasize"]
			if v == "" {
				return []check.Result{check.SkipR("sshd", "sshd does not report RequiredRSASize (OpenSSH before 9.1, or the setting could not be seen)")}
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				return []check.Result{check.IncompleteR("sshd", "RequiredRSASize could not be read", "requiredrsasize "+v)}
			}
			if n < 2048 {
				return []check.Result{check.FailR("sshd", "sshd accepts RSA keys of "+v+" bits", "requiredrsasize "+v)}
			}
			return []check.Result{check.PassR("sshd", "sshd refuses RSA keys shorter than "+v+" bits")}
		},
	})
}
