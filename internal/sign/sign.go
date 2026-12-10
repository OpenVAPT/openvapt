// Package sign makes reports tamper-evident with Ed25519 signatures.
//
// Honest scope: the key is generated on the user's own machine and kept
// there (~/.config/openvapt/report-key, mode 0600). A valid signature shows
// the report was not edited since the holder of that key produced it. It does
// NOT prove the machine is secure, and it is not an endorsement by the
// OpenVAPT project, which never sees reports or keys.
//
// What is signed: the exact bytes of report.json without its integrity block
// (report.CanonicalJSON), and nothing else. report.html, report.md and
// report.sarif are not signed; they are views to compare with the verified
// report.json. Verification decodes the file strictly, rebuilds
// the canonical JSON and requires the file to match it byte for byte, so an
// added field, a duplicate key or a key in another letter case fails.
package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/openvapt/openvapt/internal/report"
)

// Format is the current digest format recorded in report.Integrity.Format.
const Format = "openvapt.sign/2"

// ErrNoConfigDir means there is no per-user configuration folder, so there
// is no private place to keep a key. Reports are then left unsigned rather
// than keeping a key in a shared folder such as /tmp.
var ErrNoConfigDir = errors.New("no user configuration folder to keep a private signing key in")

// KeyPath returns the default private key location.
func KeyPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" || !filepath.IsAbs(dir) {
		return "", ErrNoConfigDir
	}
	return filepath.Join(dir, "openvapt", "report-key"), nil
}

// LoadOrCreateKey reads the private key, creating a new one if absent. The
// key folder must be a real directory (not a symlink) owned by the effective
// user with mode 0700, and the key a regular file owned by that user that
// group and others cannot access.
//
// Nothing is checked by path and then opened by path. The folder is reached
// one component at a time through open folder handles (openKeyDir), the key
// is opened or created through the folder's handle, and owner, type and mode
// are read from the open descriptors, so swapping a folder or the key for a
// link between a check and its use changes nothing.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	dir, name := filepath.Dir(path), filepath.Base(path)
	d, err := openKeyDir(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	st, err := d.Stat(".")
	if err != nil {
		return nil, err
	}
	if err := checkPrivate(dir, st, true); err != nil {
		return nil, err
	}
	lst, err := d.Lstat(name)
	if err == nil {
		return loadKey(d, path, name, lst)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	// O_EXCL never follows a link in the last element and never reuses a file.
	f, err := d.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	fst, err := f.Stat()
	if err == nil {
		err = checkPrivate(path, fst, false)
	}
	if err == nil {
		_, err = f.Write([]byte(base64.StdEncoding.EncodeToString(priv)))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return priv, nil
}

// loadKey opens the key through the folder handle and checks the opened
// descriptor: it must be the entry Lstat saw (so not a link, and not swapped
// since), a regular file, private, and owned by the effective user.
func loadKey(d *os.Root, path, name string, lst os.FileInfo) (ed25519.PrivateKey, error) {
	if lst.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink; refusing to use it for the signing key", path)
	}
	if !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("%s has the wrong file type for the signing key", path)
	}
	f, err := d.OpenFile(name, os.O_RDONLY|openKeyFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(fst, lst) {
		return nil, fmt.Errorf("%s changed while it was being opened; refusing to use it for the signing key", path)
	}
	if err := checkPrivate(path, fst, false); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("key file %s is corrupt", path)
	}
	return ed25519.PrivateKey(raw), nil
}

// checkPrivate requires the opened object to be a directory (or a regular
// file), owned by the effective user, with no group or other permissions.
// st must come from the open handle or descriptor, never from the path.
func checkPrivate(p string, st os.FileInfo, wantDir bool) error {
	if wantDir && !st.IsDir() || !wantDir && !st.Mode().IsRegular() {
		return fmt.Errorf("%s has the wrong file type for the signing key", p)
	}
	if strictPerms && st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be accessible by group or others (chmod go-rwx)", p)
	}
	if !ownedByEUID(st) {
		return fmt.Errorf("%s is not owned by the effective user", p)
	}
	return nil
}

// maxLinkHops bounds symlink resolution on the way to the key folder.
// The walk below is not shared with sys.untrustedAnchor on purpose: that one
// only reads, trusts root-only folders and reports where trust ends, while
// this one creates missing folders, also trusts the effective user and holds
// a handle on every step.
const maxLinkHops = 40

// openKeyDir opens the key folder, creating missing folders with mode 0700,
// without ever trusting a path string twice. It walks from the filesystem
// root one component at a time; each step is an Lstat and an open on the
// handle of the folder before it, and the opened folder must be the entry
// that was just examined.
//
// A symlink on the way is followed only when it sits in a folder that
// nobody but root or the effective user can write (linkSafeDir), so links
// the system or the user set up themselves keep working (/home moved to
// another disk, ~/.config managed by a dotfiles tool). A link in a folder
// another user controls is refused: when a scan runs as root with HOME left
// at a user's home, that user cannot steer root into creating a folder and
// a key file somewhere else. The key folder itself must never be a link.
func openKeyDir(dir string) (*os.Root, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%s is not an absolute path; refusing to use it for the signing key", dir)
	}
	vol := filepath.VolumeName(dir) + string(filepath.Separator)
	split := func(p string) []string {
		var out []string
		for _, c := range strings.Split(filepath.Clean(p)[len(filepath.VolumeName(p)):], string(filepath.Separator)) {
			if c != "" {
				out = append(out, c)
			}
		}
		return out
	}
	parts := split(dir)
	cur, err := os.OpenRoot(vol)
	if err != nil {
		return nil, err
	}
	curPath, hops := vol, 0
	fail := func(err error) (*os.Root, error) { _ = cur.Close(); return nil, err }
	for i := 0; i < len(parts); i++ {
		name := parts[i]
		lst, err := cur.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			if err := cur.Mkdir(name, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return fail(err)
			}
			lst, err = cur.Lstat(name)
		}
		if err != nil {
			return fail(err)
		}
		here := filepath.Join(curPath, name)
		if lst.Mode()&os.ModeSymlink != 0 {
			if i == len(parts)-1 {
				return fail(fmt.Errorf("%s is a symlink; refusing to use it for the signing key", here))
			}
			st, err := cur.Stat(".")
			if err != nil {
				return fail(err)
			}
			if hops++; hops > maxLinkHops || !linkSafeDir(st) {
				return fail(fmt.Errorf("%s is a symlink in a folder another user can change; refusing to use it for the signing key", here))
			}
			target, err := cur.Readlink(name)
			if err != nil {
				return fail(err)
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(curPath, target)
			}
			// Start again from the root with the link spliced in. curPath
			// holds no links, so cleaning ".." out of the result is exact.
			parts = append(split(target), parts[i+1:]...)
			_ = cur.Close()
			if cur, err = os.OpenRoot(vol); err != nil {
				return nil, err
			}
			curPath, i = vol, -1
			continue
		}
		if !lst.IsDir() {
			return fail(fmt.Errorf("%s has the wrong file type for the signing key", here))
		}
		next, err := cur.OpenRoot(name)
		if err != nil {
			return fail(err)
		}
		if st, err := next.Stat("."); err != nil || !os.SameFile(st, lst) {
			_ = next.Close()
			return fail(fmt.Errorf("%s changed while it was being opened; refusing to use it for the signing key", here))
		}
		_ = cur.Close()
		cur, curPath = next, here
	}
	return cur, nil
}

// digest is SHA-256 of the canonical report bytes for the given format.
func digest(r *report.Report, format string) ([]byte, error) {
	var b []byte
	var err error
	switch format {
	case Format:
		b, err = r.CanonicalJSON()
	case "":
		// Legacy digest: releases before openvapt.sign/2 hashed the compact
		// JSON of the report and wrote no format value. It is kept so those
		// reports still verify, under the same strict, byte-exact file check.
		// Removal: this case will be deleted in v1.0.0, after which a report
		// without a format value is answered with "cannot verify", like any
		// unknown format. See docs/REPORT_SIGNING.md.
		cp := *r
		cp.Integrity = nil
		b, err = json.Marshal(&cp)
	default:
		return nil, fmt.Errorf("cannot verify: unknown signature format %q", format)
	}
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

// Fingerprint is the key id written into reports and shown to users: the
// full SHA-256 of the public key, 64 hex characters.
func Fingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

// shortKeyIDLen is the length of the key id older releases wrote and
// printed: the first 16 hex characters (64 bits) of the fingerprint. A 64
// bit id can be matched by a different key with a large but feasible search,
// so it identifies a key only weakly.
const shortKeyIDLen = 16

// KeyID is the legacy short key id, the first 16 hex characters of
// Fingerprint. New code shows and compares Fingerprint.
func KeyID(pub ed25519.PublicKey) string { return Fingerprint(pub)[:shortKeyIDLen] }

// normalizeKeyID lower-cases an id typed by a user and drops the spaces and
// colons fingerprints are often grouped with.
func normalizeKeyID(id string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", ":", "", "\t", "").Replace(strings.TrimSpace(id)))
}

// IsShortKeyID reports whether id is a legacy short key id: a hex prefix of
// at least 16 but fewer than 64 characters. Verify accepts it as a prefix
// of the fingerprint; callers print a warning, because only the full
// fingerprint identifies the key.
func IsShortKeyID(id string) bool {
	n := len(normalizeKeyID(id))
	return n >= shortKeyIDLen && n < sha256.Size*2
}

// matchKeyID compares the id a user expects with a public key: the full
// fingerprint must be equal; a legacy short id must be a prefix of it.
// Anything shorter than 16 characters or not hex never matches.
func matchKeyID(pub ed25519.PublicKey, want string) bool {
	want = normalizeKeyID(want)
	if len(want) < shortKeyIDLen || len(want) > sha256.Size*2 {
		return false
	}
	if _, err := hex.DecodeString(want + strings.Repeat("0", len(want)%2)); err != nil {
		return false
	}
	return strings.HasPrefix(Fingerprint(pub), want)
}

// Sign attaches an Integrity block to r. The digest covers the exact bytes
// of r.CanonicalJSON(), which report.json reproduces with the block added.
func Sign(r *report.Report, priv ed25519.PrivateKey) error {
	r.Integrity = nil
	d, err := digest(r, Format)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	r.Integrity = &report.Integrity{
		Algorithm: "ed25519",
		SHA256:    hex.EncodeToString(d),
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		KeyID:     Fingerprint(pub),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, d)),
		Format:    Format,
	}
	return nil
}

// VerifyBytes checks a report.json file exactly as stored. It decodes the
// bytes strictly (no unknown fields, duplicate keys or letter case variants),
// requires them to be the canonical JSON of the decoded report (one trailing
// newline is tolerated), and then checks the signature. Older formats that
// cannot be checked this way are reported as such, never as a mismatch.
func VerifyBytes(b []byte, wantKeyID string) (*report.Report, error) {
	r, err := report.ParseStrict(b)
	if err != nil {
		var probe struct {
			Schema    string          `json:"schema"`
			Integrity json.RawMessage `json:"integrity"`
		}
		if json.Unmarshal(b, &probe) == nil && probe.Schema != "" && probe.Schema != report.SchemaVersion && len(probe.Integrity) > 0 {
			return nil, fmt.Errorf("cannot verify: signed with an older report format (%s); re-run the scan with this version to get a verifiable report", probe.Schema)
		}
		return nil, err
	}
	if r.Integrity == nil {
		return nil, errors.New("report is not signed")
	}
	if r.Schema != report.SchemaVersion {
		return nil, fmt.Errorf("cannot verify: signed with an older report format (%s); re-run the scan with this version to get a verifiable report", r.Schema)
	}
	canon, err := r.JSON()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(b, canon) && !bytes.Equal(b, append(canon, '\n')) {
		return nil, errors.New("report file was modified after signing (it is not the exact file that was signed)")
	}
	if err := Verify(r, wantKeyID); err != nil {
		return nil, err
	}
	return r, nil
}

// VerifyFile reads path (at most report.MaxReportSize bytes) and calls
// VerifyBytes.
func VerifyFile(path string, wantKeyID string) (*report.Report, error) {
	b, err := report.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return VerifyBytes(b, wantKeyID)
}

// Verify checks the Integrity block of an in-memory report. If wantKeyID is
// not empty, the report must also be signed by that key (share your key id
// out of band): the full 64 character fingerprint, or a legacy short id of
// 16 or more characters, which is matched as a prefix (see IsShortKeyID). To check a file, use VerifyFile, which also proves the file
// bytes are exactly what was signed.
func Verify(r *report.Report, wantKeyID string) error {
	in := r.Integrity
	if in == nil {
		return errors.New("report is not signed")
	}
	if in.Algorithm != "ed25519" {
		return fmt.Errorf("unsupported algorithm %q", in.Algorithm)
	}
	pub, err := base64.StdEncoding.DecodeString(in.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid public key")
	}
	sig, err := base64.StdEncoding.DecodeString(in.Signature)
	if err != nil {
		return errors.New("invalid signature encoding")
	}
	d, err := digest(r, in.Format)
	if err != nil {
		return err
	}
	if hex.EncodeToString(d) != in.SHA256 {
		return errors.New("report content was modified after signing (digest mismatch)")
	}
	if !ed25519.Verify(pub, d, sig) {
		return errors.New("signature is invalid")
	}
	// The key id printed in the report is outside the signed bytes. Refuse a
	// report whose printed id is not the id of the key that signed it, so
	// nobody can show a familiar id next to another key's signature.
	if id := normalizeKeyID(in.KeyID); len(id) < shortKeyIDLen || !strings.HasPrefix(Fingerprint(pub), id) {
		return errors.New("the key id written in the report does not belong to its public key")
	}
	if wantKeyID != "" && !matchKeyID(pub, wantKeyID) {
		return fmt.Errorf("signed by key %s, expected %s", Fingerprint(pub), wantKeyID)
	}
	return nil
}
