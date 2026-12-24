package host

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/sys"
)

const moduliFile = "/etc/ssh/moduli"

// moduliSizes counts the usable lines of a moduli file by the size of the
// prime. moduli(5): seven fields, the fifth is the size in bits, counted from
// zero, so that 2047 stands for a prime of 2048 bits.
func moduliSizes(text string) (sizes map[int]int, malformed int) {
	sizes = map[int]int{}
	for _, l := range activeLines(text) {
		f := strings.Fields(l)
		if len(f) != 7 {
			malformed++
			continue
		}
		n, err := strconv.Atoi(f[4])
		if err != nil || n <= 0 {
			malformed++
			continue
		}
		sizes[n+1]++
	}
	return sizes, malformed
}

// hostKey is the type and size of an SSH public key.
type hostKey struct {
	algo string
	bits int // RSA only
}

var errHostKey = errors.New("not an SSH public key")

// parseHostKey reads a public key line: type, base64 data and a comment. The
// data repeats the type and for ssh-rsa holds the exponent and the modulus
// (RFC 4253, section 6.6).
func parseHostKey(text string) (hostKey, error) {
	lines := activeLines(text)
	if len(lines) != 1 {
		return hostKey{}, errHostKey
	}
	f := strings.Fields(lines[0])
	if len(f) < 2 {
		return hostKey{}, errHostKey
	}
	raw, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return hostKey{}, errHostKey
	}
	next := func() ([]byte, bool) {
		if len(raw) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(raw)
		if int64(n) > int64(len(raw)-4) {
			return nil, false
		}
		part := raw[4 : 4+n]
		raw = raw[4+n:]
		return part, true
	}
	algo, ok := next()
	if !ok || string(algo) != f[0] {
		return hostKey{}, errHostKey
	}
	k := hostKey{algo: f[0]}
	if k.algo == "ssh-rsa" {
		_, ok1 := next()
		modulus, ok2 := next()
		if k.bits = new(big.Int).SetBytes(modulus).BitLen(); !ok1 || !ok2 || k.bits == 0 {
			return hostKey{}, errHostKey
		}
	}
	return k, nil
}

// offersKey reports whether sshd uses a host key of this type, going by its
// list of algorithms. The list must be a full one, see fullList.
func offersKey(algo, list string) bool {
	names := []string{algo}
	if algo == "ssh-rsa" {
		names = append(names, "rsa-sha2-256", "rsa-sha2-512")
	}
	return slices.ContainsFunc(strings.Split(list, ","), func(n string) bool {
		n, _, _ = strings.Cut(strings.TrimSpace(n), "-cert-v01@")
		return slices.ContainsFunc(names, func(a string) bool { m, err := path.Match(n, a); return m || err != nil })
	})
}

// fullList reports whether an algorithm setting names every method, and does
// not only change a default that cannot be seen.
func fullList(list string) bool { return list != "" && !strings.ContainsAny(list[:1], "+-^") }

const hostKeyFiles = "/etc/ssh/ssh_host_*_key"

var (
	refModuli5   = check.Ref{Title: "moduli(5), OpenBSD manual pages", URL: "https://man.openbsd.org/moduli.5"}
	refRFC8270   = check.Ref{Title: "RFC 8270, Increase the Secure Shell Minimum Recommended Diffie-Hellman Modulus Size to 2048 Bits", URL: "https://www.rfc-editor.org/rfc/rfc8270"}
	refNIST80057 = check.Ref{Title: "NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management", URL: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"}
	refBSI021021 = check.Ref{Title: "BSI TR-02102-1, Cryptographic Mechanisms: Recommendations and Key Lengths", URL: "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.html"}
	refBSI021024 = check.Ref{Title: "BSI TR-02102-4, Use of Secure Shell (SSH)", URL: "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-4.html"}
)

func init() {
	check.Register(&check.Check{
		ID: "HOST-SSH-019", Title: "SSH Key Exchange File Allows Short Primes", Domain: check.DomainHost,
		Severity: check.Low, Category: check.CatCrypto, Effort: check.EffortLow,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Summary:   "Checks the file of prime numbers that sshd uses for the Diffie-Hellman group exchange for primes below 3072 bits.",
		Rationale: "With the group exchange methods the client asks for a size and sshd picks a prime from /etc/ssh/moduli. The file that comes with OpenSSH holds primes of 2048 bits as well, and a client that asks for them gets one. This is a small weakness, not an emergency: NIST accepts 2048 bits (a strength of 112 bits) until the end of 2030 and no longer after that, while the German BSI already asks for at least 3000 bits. A recorded session can be attacked years later.",
		Detection: "Reads kexalgorithms from the effective sshd configuration and, when a diffie-hellman-group-exchange method is offered, reads /etc/ssh/moduli and fails when it lists a prime below 3072 bits (3071 in the file, which counts from zero). Passes when no such method is offered, which is the default of OpenSSH since 10.0. When the method list cannot be seen, as in a scan without root, and the file holds short primes, the result is incomplete.",
		Fix:       "Simplest: stop offering the method. Set  KexAlgorithms -diffie-hellman-group-exchange-*  in /etc/ssh/sshd_config, run  sshd -t  and reload sshd; current clients use other methods. On Red Hat, Fedora and related systems the system-wide crypto policy sets the list first, so put the line in a file that sorts before it, such as /etc/ssh/sshd_config.d/40-kex.conf . Or keep only the long primes:  awk '$5 >= 3071' /etc/ssh/moduli > /etc/ssh/moduli.new , check that the new file is not empty, then  mv /etc/ssh/moduli.new /etc/ssh/moduli . An update of the package can bring the short ones back. Keep your session open until a new login works.",
		Verify:    "sshd -T | grep -i '^kexalgorithms'  shows no group-exchange method, or  awk '$5 < 3071 && !/^#/' /etc/ssh/moduli  prints nothing.",
		Refs:      []check.Ref{refModuli5, refRFC8270, refNIST80057, refBSI021024, {Title: "OpenSSH release notes (sshd no longer offers finite field Diffie-Hellman by default)", URL: "https://www.openssh.com/releasenotes.html"}},
		Standards: check.Standards{CWE: []string{"CWE-326"}, OWASP: []string{"A04:2025"}, NIST: []string{"SC-8", "SC-12", "SC-13"}, CISTopic: "SSH server configuration: key exchange algorithms"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			cfg, ok := collect.SSHD(ctx, s)
			if !ok {
				return []check.Result{check.SkipR("sshd", "SSH daemon configuration not found")}
			}
			kex := cfg["kexalgorithms"]
			known := fullList(kex)
			if known && !strings.Contains(kex, "diffie-hellman-group-exchange-") {
				return []check.Result{check.PassR("sshd", "No Diffie-Hellman group exchange method is offered, so the file is not used")}
			}
			if f := cfg["modulifile"]; f != "" && f != moduliFile {
				return []check.Result{check.IncompleteR("sshd", "sshd reads its primes from another file, which this check does not read", "modulifile "+f)}
			}
			text, st := readState(ctx, s, moduliFile)
			switch st {
			case fileMissing:
				return []check.Result{check.PassR(moduliFile, "The file does not exist, so sshd uses a built-in group: 4096 bits or more, or 2048 bits for a client that accepts less than 3072")}
			case fileUnreadable:
				return []check.Result{check.IncompleteR(moduliFile, "The file could not be read in full")}
			}
			sizes, malformed := moduliSizes(text)
			var bits []int
			for n := range sizes {
				bits = append(bits, n)
			}
			slices.Sort(bits)
			var short, long []string
			for _, n := range bits {
				line := fmt.Sprintf("%d prime(s) of %d bits", sizes[n], n)
				if n < 3072 {
					short = append(short, line)
				} else {
					long = append(long, line)
				}
			}
			switch {
			case len(short) > 0 && known:
				return []check.Result{check.FailR(moduliFile, "sshd offers the group exchange and may pick a prime below 3072 bits", short...)}
			case len(short) > 0:
				return []check.Result{check.IncompleteR(moduliFile, "The file holds primes below 3072 bits, but whether sshd offers the group exchange could not be seen. Run the scan as root", short...)}
			case len(bits) == 0 || malformed > 0:
				return []check.Result{check.IncompleteR(moduliFile, fmt.Sprintf("%d line(s) of the file could not be understood", malformed), long...)}
			}
			return []check.Result{check.PassR(moduliFile, "Every prime has 3072 bits or more", long...)}
		},
	})

	check.Register(&check.Check{
		ID: "HOST-SSH-020", Title: "Weak SSH Host Key", Domain: check.DomainHost,
		Severity: check.Low, Category: check.CatCrypto, Effort: check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Summary:   "Checks the type and size of the keys with which this server proves who it is, for DSA and for RSA below 3072 bits.",
		Rationale: "Clients recognise a server by its host key. Whoever can work out the private half can pose as the server and read what is typed, passwords included. DSA keys in SSH have 1024 bits, NIST no longer approves DSA for new signatures (FIPS 186-5), and OpenSSH removed it. RSA with 2048 bits is not broken: NIST accepts it until the end of 2030 and no longer after that, and the German BSI asks for at least 3000 bits. A host key often stays in use for ten years, so a short one is worth replacing at the next chance.",
		Detection: "Reads the public files /etc/ssh/ssh_host_*_key.pub and nothing of the private keys. Fails for a DSA key and for an RSA key below 3072 bits that sshd uses. A key is noted only when no HostKey line names it or when hostkeyalgorithms leaves out its type, both in the effective sshd configuration. When these settings cannot be seen, as in a scan without root, or when a HostKey line names a file elsewhere, the result is incomplete. Only the file name, type and size are reported.",
		Fix:       "Most servers also have an Ed25519 key, which current clients prefer. To replace the RSA key:  ssh-keygen -t rsa -b 3072 -f /etc/ssh/ssh_host_rsa_key -N ''  (it asks before it replaces the file), then reload sshd. For DSA, delete /etc/ssh/ssh_host_dsa_key and its .pub file and any HostKey line that names it. Caution: clients that know the old key show a warning at the next login. Tell your users first and give them the new fingerprint from  ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub .",
		Verify:    "for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf \"$f\"; done  shows no DSA key and no RSA key below 3072.",
		Refs:      []check.Ref{{Title: "NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths", URL: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"}, refNIST80057, {Title: "NIST FIPS 186-5, Digital Signature Standard", URL: "https://csrc.nist.gov/pubs/fips/186-5/final"}, refBSI021021, refSSHDManual},
		Standards: check.Standards{CWE: []string{"CWE-326"}, OWASP: []string{"A04:2025"}, NIST: []string{"SC-12", "SC-13", "IA-3"}, CISTopic: "SSH server configuration: host keys"},
		Run: func(ctx context.Context, s sys.System) []check.Result {
			files, unread := readAll(ctx, s, hostKeyFiles+".pub")
			private, _ := s.Glob(hostKeyFiles) // names only
			if len(files)+len(unread)+len(private) == 0 {
				return []check.Result{check.SkipR("/etc/ssh", "No SSH host key was found")}
			}
			cfg, ok := collect.SSHD(ctx, s)
			algos, inUse := cfg["hostkeyalgorithms"], strings.Fields(cfg["hostkey"])
			if !ok && exists(s, "/etc/ssh/sshd_config") {
				unread = append(unread, "the sshd configuration")
			}
			for _, p := range inUse {
				if ok, err := path.Match(hostKeyFiles, strings.TrimSuffix(p, ".pub")); !ok || err != nil {
					unread = append(unread, p+" (a host key in another place, which this check does not read)")
				}
			}
			if !ok || cfg[collect.SSHDSourceKey] == collect.SSHDSourceFile {
				// Files alone do not show the defaults, nor a part that is hidden.
				algos, inUse = "", nil
			}
			for _, p := range private {
				if (len(inUse) == 0 || slices.Contains(inUse, p)) && !exists(s, p+".pub") {
					unread = append(unread, p+" (no public half beside it, and the private key is never read)")
				}
			}
			var bad, notes []string
			for _, f := range files {
				k, err := parseHostKey(f.Text)
				if err != nil {
					unread = append(unread, f.Path+" ("+err.Error()+")")
					continue
				}
				line, weak := f.Path+": "+k.algo, k.algo == "ssh-dss"
				if k.algo == "ssh-rsa" {
					line, weak = fmt.Sprintf("%s, %d bits", line, k.bits), k.bits < 3072
				}
				switch {
				case !weak:
					notes = append(notes, line)
				case len(inUse) > 0 && !slices.Contains(inUse, f.Path) && !slices.Contains(inUse, strings.TrimSuffix(f.Path, ".pub")):
					notes = append(notes, line+", not named by a HostKey line, so not used")
				case fullList(algos) && !offersKey(k.algo, algos):
					notes = append(notes, line+", not offered by sshd")
				case !fullList(algos) || len(inUse) == 0:
					unread = append(unread, line+", but whether sshd uses it could not be seen")
				default:
					bad = append(bad, line)
				}
			}
			switch {
			case len(bad) > 0:
				return []check.Result{check.FailR("/etc/ssh", "The server proves its identity with a weak key", bad...)}
			case len(unread) > 0:
				return []check.Result{check.IncompleteR("/etc/ssh", "Some host keys could not be judged. Run the scan as root", unread...)}
			}
			return []check.Result{check.PassR("/etc/ssh", "No weak SSH host key is in use", notes...)}
		},
	})
}
