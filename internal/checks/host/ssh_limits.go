package host

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

// SSH connection limits, post-quantum key exchange and the protection of
// users' own SSH folders. Only sshd -T, the sshd config files and file
// metadata are read; private keys are never opened.

var (
	refFIPS203     = check.Ref{Title: "NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard", URL: "https://csrc.nist.gov/pubs/fips/203/final"}
	refSSHManual   = check.Ref{Title: "OpenBSD, ssh(1) manual page (FILES)", URL: "https://man.openbsd.org/ssh#FILES"}
	refNISTIR7966  = check.Ref{Title: "NIST IR 7966, Security of Interactive and Automated Access Management Using Secure Shell (SSH)", URL: "https://csrc.nist.gov/pubs/ir/7966/final"}
	pqKexFragments = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"}
)

// sshMaxStartups parses MaxStartups: "start:rate:full", or one number N,
// which sshd treats as N:100:N.
func sshMaxStartups(v string) (start, rate, full int, ok bool) {
	p := strings.Split(strings.TrimSpace(v), ":")
	n := make([]int, len(p))
	for i, x := range p {
		y, err := strconv.Atoi(x)
		if err != nil || y < 0 {
			return 0, 0, 0, false
		}
		n[i] = y
	}
	switch len(n) {
	case 1:
		return n[0], 100, n[0], true
	case 3:
		return n[0], n[1], n[2], true
	}
	return 0, 0, 0, false
}

// sshLimitIssues judges MaxStartups, MaxSessions, ClientAliveInterval and
// ClientAliveCountMax, applying the OpenSSH defaults (10:30:100, 10, 0 and
// 3) to keywords that are not set.
func sshLimitIssues(cfg map[string]string) []string {
	get := func(k, def string) (string, string) {
		if v := cfg[k]; v != "" {
			return v, ""
		}
		return def, " (not set, default)"
	}
	var bad []string
	v, note := get("maxstartups", "10:30:100")
	if start, rate, full, ok := sshMaxStartups(v); !ok {
		bad = append(bad, "maxstartups "+v+" could not be read")
	} else if start > 10 || rate < 30 || full > 60 {
		bad = append(bad, "maxstartups "+v+note+": allows more than 10:30:60 unauthenticated connections")
	}
	v, note = get("maxsessions", "10")
	if n, err := strconv.Atoi(v); err != nil {
		bad = append(bad, "maxsessions "+v+" could not be read")
	} else if n > 10 {
		bad = append(bad, "maxsessions "+v+note+": more than 10 sessions per connection")
	}
	v, note = get("clientaliveinterval", "0")
	interval, ok := collect.SSHSeconds(v)
	switch {
	case !ok:
		bad = append(bad, "clientaliveinterval "+v+" could not be read")
	case interval == 0:
		bad = append(bad, "clientaliveinterval 0"+note+": dead or abandoned sessions are never closed")
	}
	v, note = get("clientalivecountmax", "3")
	if n, err := strconv.Atoi(v); err != nil {
		bad = append(bad, "clientalivecountmax "+v+" could not be read")
	} else if n == 0 {
		bad = append(bad, "clientalivecountmax 0"+note+": unanswered keep-alive messages never end the session")
	}
	return bad
}

func init() {
	check.Register(&check.Check{
		ID:        "HOST-SSH-014",
		Title:     "SSH Connection and Session Limits Too Loose",
		Domain:    check.DomainHost,
		Severity:  check.Low,
		Category:  check.CatConfig,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
		Summary:   "Checks the SSH limits on unauthenticated connections, sessions per connection and idle or dead sessions.",
		Rationale: "MaxStartups caps how many connections may sit at the login stage, which is what a flood of half-open logins fills up. MaxSessions limits how much one stolen connection can multiply. ClientAliveInterval and ClientAliveCountMax close sessions whose client has gone away, so an abandoned or hijacked connection does not stay open for days.",
		Detection: "Reads maxstartups, maxsessions, clientaliveinterval and clientalivecountmax from the effective sshd configuration (sshd -T, or the config files with OpenSSH defaults for unset keywords: 10:30:100, 10, 0 and 3). Fails when MaxStartups allows more than 10:30:60, MaxSessions is above 10, ClientAliveInterval is 0 (keep-alive checks off) or ClientAliveCountMax is 0 (sessions never ended).",
		Fix:       "In /etc/ssh/sshd_config set  MaxStartups 10:30:60 ,  MaxSessions 10  (lower if you do not use connection multiplexing),  ClientAliveInterval 300  and  ClientAliveCountMax 3 . Run  sshd -t  and reload sshd, keeping your current session open until a new login works.",
		Verify:    "sshd -T | grep -Ei '^(maxstartups|maxsessions|clientaliveinterval|clientalivecountmax)'",
		Refs:      []check.Ref{refSSHDManual, refCISBenchmarks},
		Standards: check.Standards{CWE: []string{"CWE-770", "CWE-613"}, NIST: []string{"AC-10", "AC-12", "SC-5"}, CISTopic: "SSH server configuration: MaxStartups, MaxSessions and idle timeout"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			cfg, ok := collect.SSHD(ctx, s)
			if !ok {
				return []check.Result{check.SkipR("sshd", "SSH daemon configuration not found")}
			}
			if bad := sshLimitIssues(cfg); len(bad) > 0 {
				return []check.Result{check.FailR("sshd", "SSH connection or session limits are too loose", bad...)}
			}
			return []check.Result{check.PassR("sshd", "SSH connection, session and keep-alive limits are set")}
		},
	})

	check.Register(&check.Check{
		ID:        "HOST-SSH-015",
		Title:     "SSH Offers No Post-Quantum Hybrid Key Exchange",
		Domain:    check.DomainHost,
		Severity:  check.Info,
		Category:  check.CatCrypto,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
		Summary:   "Reports whether the SSH server offers a hybrid post-quantum key exchange on an OpenSSH release that supports one.",
		Rationale: "Traffic recorded today can be decrypted later if a large quantum computer breaks the classical key exchange. OpenSSH has offered a hybrid method by default since 9.0 (sntrup761x25519-sha512) and added mlkem768x25519-sha256 in 9.9, which combine a post-quantum algorithm with X25519 so the session is no weaker than before. A custom KexAlgorithms line written years ago often leaves them out. This is informational: nothing is broken today.",
		Detection: "Reads the installed openssh-server version from the package inventory; versions before 9.0, or an unknown version, are skipped. On 9.0 and later it reads kexalgorithms from the effective sshd configuration and reports a list that holds neither an mlkem768x25519-sha256 nor an sntrup761x25519-sha512 variant. With no KexAlgorithms line in the config files, the default list applies and already includes one.",
		Fix:       "Remove the custom KexAlgorithms line so the OpenSSH default applies, or add the hybrid methods at the front, for example  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256  (leave out mlkem768x25519-sha256 before OpenSSH 9.9). Run  sshd -t  and reload sshd.",
		Verify:    "sshd -T | grep -i '^kexalgorithms'  lists mlkem768x25519-sha256 or sntrup761x25519-sha512.",
		Refs:      []check.Ref{refSSHDManual, refFIPS203},
		Standards: check.Standards{CWE: []string{"CWE-327"}, NIST: []string{"SC-8", "SC-13"}, CISTopic: "SSH server configuration: key exchange algorithms"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			cfg, ok := collect.SSHD(ctx, s)
			if !ok {
				return []check.Result{check.SkipR("sshd", "SSH daemon configuration not found")}
			}
			major, _, raw, vok := collect.OpenSSHVersion(ctx, s)
			if !vok {
				return []check.Result{check.SkipR("sshd", "The installed OpenSSH version is not known, so support for hybrid key exchange cannot be judged")}
			}
			if major < 9 {
				return []check.Result{check.SkipR("sshd", "openssh-server "+raw+" is older than 9.0 and does not offer a hybrid post-quantum key exchange by default")}
			}
			kex := cfg["kexalgorithms"]
			if kex == "" {
				if cfg[collect.SSHDSourceKey] == collect.SSHDSourceFile {
					return []check.Result{check.PassR("sshd", "No KexAlgorithms line is set, so the OpenSSH default list applies, which includes a hybrid post-quantum method", "openssh-server "+raw)}
				}
				return []check.Result{check.SkipR("sshd", "The key exchange list is not available from sshd -T")}
			}
			for _, alg := range strings.Split(kex, ",") {
				for _, pq := range pqKexFragments {
					if strings.HasPrefix(strings.TrimSpace(alg), pq) {
						return []check.Result{check.PassR("sshd", "A hybrid post-quantum key exchange is offered", "kexalgorithms includes "+strings.TrimSpace(alg))}
					}
				}
			}
			return []check.Result{check.FailR("sshd", "No hybrid post-quantum key exchange is offered although this OpenSSH supports one", "openssh-server "+raw, "kexalgorithms "+kex)}
		},
	})

	check.Register(&check.Check{
		ID:        "HOST-SSH-016",
		Title:     "User SSH Folders or Private Keys Open to Other Users",
		Domain:    check.DomainHost,
		Severity:  check.Medium,
		Category:  check.CatAccess,
		Effort:    check.EffortLow,
		CVSS:      "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		Summary:   "Checks that each account's ~/.ssh folder is private to its owner and that private key files in it cannot be read by group or others.",
		Rationale: "A private key that another local account can read is a login to every server that trusts it, with no password to guess. A ~/.ssh folder that others can enter or write to also exposes known_hosts and config, and a writable one lets them add an authorized key.",
		Detection: "Stats /root/.ssh and /home/*/.ssh (metadata only, symbolic links resolved) and fails when the folder grants any permission to group or others (anything other than 0700). Then stats the files named id_* in each folder, leaving out *.pub, and fails when a private key grants any permission to group or others. Key contents are never read.",
		Fix:       "chmod 700 ~/.ssh ; chmod 600 ~/.ssh/id_*  and  chmod 644 ~/.ssh/id_*.pub  for each listed account. If a private key was readable by others, treat it as copied: create a new key pair and remove the old public key from every authorized_keys file.",
		Verify:    "stat -c '%a %U %n' /root/.ssh /home/*/.ssh /root/.ssh/id_* /home/*/.ssh/id_*  shows 700 for folders and 600 for private keys.",
		Refs:      []check.Ref{refSSHManual, refNISTIR7966},
		Standards: check.Standards{CWE: []string{"CWE-732", "CWE-522"}, NIST: []string{"IA-5", "AC-3", "AC-6"}, CISTopic: "SSH key management and file permissions"},
		Run: check.Careful(func(_ context.Context, s sys.System) []check.Result {
			dirs := []string{"/root/.ssh"}
			more, _ := s.Glob("/home/*/.ssh")
			sort.Strings(more)
			dirs = append(dirs, more...)
			var bad []string
			var cut []check.Result
			seenDirs, seenKeys := 0, 0
			for _, d := range dirs {
				st, ok := statEffective(s, d)
				if !ok || !isDirInfo(st) {
					continue
				}
				seenDirs++
				if st.Mode.Perm()&0o077 != 0 {
					bad = append(bad, perm(st.Mode)+" "+d+" (folder should be 0700)")
				}
				keys, err := s.Glob(d + "/id_*")
				if errors.Is(err, sys.ErrTooMany) {
					cut = append(cut, check.IncompleteR(d, "The folder holds too many files, so not every key file was checked"))
				}
				sort.Strings(keys)
				for _, k := range keys {
					if strings.HasSuffix(path.Base(k), ".pub") {
						continue
					}
					ks, ok := statEffective(s, k)
					if !ok || !ks.Mode.IsRegular() {
						continue
					}
					seenKeys++
					if ks.Mode.Perm()&0o077 != 0 {
						bad = append(bad, perm(ks.Mode)+" "+k+" (private key readable or writable by group or others)")
					}
				}
			}
			if seenDirs == 0 {
				return []check.Result{check.SkipR("~/.ssh", "No user SSH folder was found (or none is visible without root)")}
			}
			if len(bad) > 0 {
				return append(cut, check.FailR("~/.ssh", "User SSH folders or private keys are open to other users", bad...))
			}
			return append(cut, check.PassR("~/.ssh", fmt.Sprintf("%d SSH folder(s) and %d private key file(s) are private to their owners", seenDirs, seenKeys)))
		}),
	})
}
