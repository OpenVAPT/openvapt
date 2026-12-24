// Package sys is the only way checks touch the machine.
//
// Checks never call os, exec or net directly. They receive a System, which
// exposes a small, read-only set of operations. This gives three guarantees:
//
//  1. Read-only: there is no write, delete or restart operation to call.
//  2. Local-only: HTTP and TLS go through scope.Dialer (loopback only).
//  3. Auditable: --dry-run swaps in a Recorder that prints every operation
//     instead of performing it, and tests swap in a Fake.
package sys

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openvapt/openvapt/internal/scope"
)

// FileInfo is the subset of file metadata checks need.
type FileInfo struct {
	Path  string
	Mode  fs.FileMode
	UID   int
	GID   int
	Size  int64
	IsDir bool
	// ModTime is the last modification time, or the zero time when the
	// system cannot provide one (in-memory fakes without a time).
	ModTime time.Time
	// Target is set only when Path is a symbolic link: the metadata of the
	// file the link resolves to (Target.Path is the resolved path), or nil
	// when the link is broken. A link's own mode is always 0777, so
	// permission checks must judge Target, never the link itself.
	Target *FileInfo
	// Refused is set when Path is a symbolic link whose target the user
	// running the scan may not look at. Target is nil then, as for a broken link.
	Refused bool
}

// Effective returns the metadata permission checks should judge: the
// resolved target of a symbolic link, or the file itself. ok is false for a
// broken link, where there is nothing to judge.
func (fi FileInfo) Effective() (FileInfo, bool) {
	if fi.Mode&fs.ModeSymlink == 0 {
		return fi, true
	}
	if fi.Target == nil {
		return FileInfo{}, false
	}
	return *fi.Target, true
}

// maxHTTPBody is the most of a response body HTTPDo keeps.
const maxHTTPBody = 64 << 10

// HTTPResponse is a trimmed HTTP response. Bodies are capped at 64 KiB.
type HTTPResponse struct {
	Status  int
	Header  http.Header
	Body    string
	Cookies []*http.Cookie
	// Truncated is true when Body is not the whole answer: it was longer
	// than the cap, or the connection broke off or timed out while it was
	// read. Not finding something in such a body proves nothing.
	Truncated bool
}

// TLSInfo describes the result of one TLS handshake.
type TLSInfo struct {
	Version uint16
	Cipher  uint16
	// Group is the key exchange group the handshake used (TLS 1.3 and
	// ECDHE suites), or 0 when the system cannot report one.
	Group tls.CurveID
	// NotBefore and NotAfter bound the leaf certificate's validity.
	NotBefore time.Time
	NotAfter  time.Time
	// OCSPServers lists the OCSP responder URLs named in the leaf
	// certificate (Authority Information Access). They are only read from
	// the certificate; nothing ever connects to them.
	OCSPServers        []string
	Subject            string
	DNSNames           []string
	SelfSigned         bool
	Trusted            bool
	TrustError         string
	PublicKeyAlgorithm string
	PublicKeyBits      int
	SignatureAlgorithm string
}

// ProbeOrigin is the one fixed Origin request header value a scan may send
// (HTTPRequest.Origin). The .invalid top-level domain is reserved by RFC 2606
// and can never name a real site.
const ProbeOrigin = "https://openvapt-cors-probe.invalid"

// HTTPRequest describes one loopback request. Every field is either a
// compile-time constant chosen by a check or a value parsed and validated
// from the local web server configuration (Vhost, Port).
type HTTPRequest struct {
	Scheme string // "http" or "https"
	Vhost  string // Host header, and SNI for https
	// Port is the loopback TCP port, "1" to "65535". Empty means the
	// scheme default: 80 for http, 443 for https.
	Port string
	Path string
	// Origin adds the fixed request header "Origin: " + ProbeOrigin, for
	// the one CORS reflection probe. No other request header can be set.
	Origin bool
	// HeadersOnly sends HEAD instead of GET, so only the status line and
	// the response headers come back and no body is ever transferred.
	HeadersOnly bool
}

// DefaultPort returns the port a scheme uses when none is given.
func DefaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// EffectivePort returns the port the request connects to.
func (r HTTPRequest) EffectivePort() string {
	if r.Port == "" {
		return DefaultPort(r.Scheme)
	}
	return r.Port
}

// HostHeader returns the Host header value: the vhost, with the port
// appended when it is not the scheme default.
func (r HTTPRequest) HostHeader() string {
	if p := r.EffectivePort(); p != DefaultPort(r.Scheme) {
		return r.Vhost + ":" + p
	}
	return r.Vhost
}

// ErrBadRequest is returned for a request with an unknown scheme, a port
// outside 1 to 65535 or a path that does not start with a slash.
var ErrBadRequest = errors.New("refused: invalid scheme, port or path")

// ValidPort reports whether p is a decimal TCP port from 1 to 65535 with no
// sign, space or leading zero.
func ValidPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == p
}

// Validate checks the request shape. Every System implementation calls it,
// so the fake and the dry run refuse exactly what the live system refuses.
func (r HTTPRequest) Validate() error {
	if r.Scheme != "http" && r.Scheme != "https" || !ValidPort(r.EffectivePort()) || !strings.HasPrefix(r.Path, "/") || r.Vhost == "" || strings.ContainsAny(r.Vhost, "/:@ \t\r\n") {
		return ErrBadRequest
	}
	return nil
}

type ReadResult struct {
	Data     []byte
	Complete bool
}
type WalkResult struct {
	Files    []FileInfo
	Complete bool
	Linked   bool // the root itself was a symbolic link, so nothing was listed
}

// System is the complete set of operations a check may perform.
type System interface {
	ReadFile(ctx context.Context, path string) (ReadResult, error)
	Stat(path string) (FileInfo, error)
	// StatIn is Stat for the file rel in the folder root. Links are followed
	// only while they stay inside root; one that leads out gives ErrOutside.
	StatIn(root, rel string) (FileInfo, error)
	// Readlink returns the target of a /proc/<pid>/exe or /proc/<pid>/fd/<n>
	// link, and refuses every other path. The target is not opened.
	Readlink(path string) (string, error)
	// FileCaps returns the raw file capabilities (the security.capability
	// attribute) of a regular file, or nil when it has none. The file is not
	// read and a symbolic link is refused.
	FileCaps(path string) ([]byte, error)
	Glob(pattern string) ([]string, error)
	// Walk lists regular files under root, at most maxFiles entries,
	// without following symlinks.
	Walk(ctx context.Context, root string, maxFiles int) (WalkResult, error)
	// WalkPrune is Walk that does not descend into any folder whose full
	// path matches one of the prune patterns (path.Match syntax, absolute).
	// Pruned folders do not make the result incomplete: the caller chose
	// not to look there and must say so.
	WalkPrune(ctx context.Context, root string, maxFiles int, prune []string) (WalkResult, error)
	// Run executes one allow-listed, read-only command.
	Run(ctx context.Context, name string, args ...string) (string, error)
	// HTTPDo fetches a path from a vhost served by this machine, connecting
	// to 127.0.0.1 on the request's port (the scheme default when empty) and
	// sending the vhost as the Host header (SNI for https), optionally with
	// the one fixed Origin header or as a headers-only (HEAD) request. It
	// never connects anywhere but 127.0.0.1.
	HTTPDo(ctx context.Context, req HTTPRequest) (HTTPResponse, error)
	// TLS performs a handshake with 127.0.0.1:port using serverName as SNI,
	// limited to the given protocol version range.
	TLS(ctx context.Context, port, serverName string, minV, maxV uint16) (TLSInfo, error)
	TLSWithCiphers(ctx context.Context, port, serverName string, cipherSuites []uint16) (TLSInfo, error)
	// TLSWithGroups performs a TLS 1.3 handshake with 127.0.0.1:port that
	// offers only the given key exchange groups.
	TLSWithGroups(ctx context.Context, port, serverName string, groups []tls.CurveID) (TLSInfo, error)
	// StartTLS asks the mail service on 127.0.0.1:port (25, 587, 143 or 110)
	// for TLS and performs a handshake, see MailTLS.
	StartTLS(ctx context.Context, port, serverName string, minV, maxV uint16, cipherSuites []uint16) (MailTLS, error)
}

// ErrNotAllowed is returned for a command that is not on the allow-list.
var ErrNotAllowed = errors.New("command not on the read-only allow-list")

// allowed lists every external command OpenVAPT may run, with the exact
// argument prefix. All of them only read state.
var allowed = [][]string{
	{"sshd", "-T"}, // print effective sshd config
	// Package managers: every entry must carry an offline flag (see
	// packageManagerOffline). apt-get -s simulates and never downloads; the
	// -o options stop it taking the dpkg lock and rewriting its binary cache
	// under /var/cache/apt. dnf and yum -C use only the metadata cache already
	// on disk, so they never contact a mirror or refresh /var/cache. They may
	// still append to their own log under /var/log and take their metadata
	// lock: cache-only mode does not turn either off.
	append([]string{"apt-get"}, AptSimulate...),
	{"dnf", "-q", "-C", "updateinfo", "list", "--security"},
	{"yum", "-q", "-C", "updateinfo", "list", "security"},
	{"nft", "list", "ruleset"},
	{"iptables", "-S"},
	{"ip6tables", "-S"},
	{"ufw", "status", "verbose"},
	{"firewall-cmd", "--state"},
	{"systemctl", "is-active"},
	{"systemctl", "is-enabled"},
	{"php", "-r"}, // only used with ini_get() expressions
	{"php", "-v"},
	{"uname", "-r"},
	{"node", "--version"}, // print the Node.js version only
	{"nodejs", "--version"},
	{"rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"},
	{"rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n"},
}

// AllowList returns a copy of the command allow-list, for the test that
// holds the dry run output to it.
func AllowList() [][]string {
	out := make([][]string, len(allowed))
	for i, a := range allowed {
		out[i] = append([]string(nil), a...)
	}
	return out
}

// AptSimulate is the one apt-get command line on the allow-list: a simulated
// dist-upgrade (so updates that need new packages, such as a new kernel ABI,
// are listed) that takes no lock, writes no cache and downloads nothing.
var AptSimulate = []string{"-s", "-o", "Debug::NoLocking=1", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "dist-upgrade"}

// packageManagerOffline names, for every package manager, the argument that
// keeps it off the network and out of its caches. A test fails when an
// allow-listed package-manager command line lacks its flag, or when a
// package manager is allow-listed without an entry here.
var packageManagerOffline = map[string]string{
	"apt-get": "-s",  // simulate
	"dnf":     "-C",  // cache only
	"yum":     "-C",  // cache only
	"rpm":     "-qa", // query the local database
}

// packageManagers are command names the test treats as package managers even
// when nobody remembered to add them to packageManagerOffline.
var packageManagers = []string{"apt", "apt-get", "apt-cache", "aptitude", "dpkg", "dnf", "dnf5", "microdnf", "yum", "rpm", "zypper", "apk", "pacman", "snap", "flatpak", "pip", "pip3", "npm", "gem"}

// IsAllowed reports whether a command line matches the allow-list.
func IsAllowed(name string, args []string) bool {
	full := append([]string{name}, args...)
	if name == "php" && len(args) == 2 && args[0] == "-r" {
		return safePHP(args[1])
	}
	// sshd -T -C evaluates the configuration for a hypothetical connection; no
	// connection is made. 192.0.2.1 is a reserved documentation address
	// (RFC 5737) used only to evaluate Match rules for non-local clients.
	if name == "sshd" && len(args) == 3 && args[0] == "-T" && args[1] == "-C" {
		// The context must be the fixed shape checked by ValidSSHDContext;
		// callers build it only from validated Match values.
		return ValidSSHDContext(args[2])
	}
	if name == "systemctl" && len(args) == 2 && (args[0] == "is-active" || args[0] == "is-enabled") {
		return validUnit(args[1])
	}
	for _, a := range allowed {
		if len(full) != len(a) {
			continue
		}
		match := true
		for i := range a {
			if full[i] != a[i] {
				match = false
				break
			}
		}
		if match {
			if name == "php" && len(args) > 1 && args[0] == "-r" && !safePHP(args[1]) {
				return false
			}
			return true
		}
	}
	return false
}

var sshdUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ValidSSHDContext reports whether c is a connection context that sshd -T -C
// may evaluate: exactly "user=<u>,host=localhost,addr=<a>", where u is a
// plain POSIX-style user name and a is an IPv4 or IPv6 literal in canonical
// form (no CIDR, zone or port). The value is passed to sshd as one argument
// with no shell, and sshd only evaluates the configuration; nothing connects.
func ValidSSHDContext(c string) bool {
	parts := strings.Split(c, ",")
	if len(parts) != 3 {
		return false
	}
	u, ok1 := strings.CutPrefix(parts[0], "user=")
	h, ok2 := strings.CutPrefix(parts[1], "host=")
	a, ok3 := strings.CutPrefix(parts[2], "addr=")
	if !ok1 || !ok2 || !ok3 || h != "localhost" || !sshdUserRe.MatchString(u) {
		return false
	}
	ip := net.ParseIP(a)
	return ip != nil && ip.String() == a
}

func validUnit(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, "/ \t\r\n") {
		return false
	}
	for _, r := range s {
		if !(r == '.' || r == '@' || r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// safePHP permits only expressions built from echo and ini_get, so the
// php -r entry can never be used to run arbitrary code.
var safePHPRe = regexp.MustCompile(`^(echo ini_get\('[A-Za-z0-9_.]+'\)(,"\\n")?;)+$`)

func safePHP(expr string) bool { return safePHPRe.MatchString(expr) }

// Live is the real implementation used by "openvapt scan".
type Live struct {
	client     *http.Client
	folders    sync.Map     // folder path to its folderList, for Glob
	remembered atomic.Int64 // names held in folders
	cut        atomic.Int64 // searches that stopped early
}

// NewLive builds a Live system whose network access is confined to loopback.
func NewLive() *Live {
	d := scope.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext:       d.DialContext,
		Proxy:             nil,                                   // never use a proxy: it would leave the machine
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- certificates are inspected and reported, never trusted; loopback only
		DisableKeepAlives: true,
	}
	return &Live{client: &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // report redirects, never follow them
		},
	}}
}

// ErrNotRegular is returned when a path is not a regular file (a FIFO,
// device, socket or directory), or is a symlink where none is allowed.
var ErrNotRegular = errors.New("refused: not a regular file")

const maxRead = 4 << 20

// maxPackageDB is the read limit for package databases. A server with a few
// thousand packages has a dpkg status file larger than maxRead, and a
// truncated database would hide installed packages from the CVE checks.
const maxPackageDB = 64 << 20

// readLimit returns the size limit for one path: maxPackageDB for the dpkg
// and apk package databases (also inside container layers), else maxRead.
func readLimit(path string) int {
	if strings.HasSuffix(path, "/var/lib/dpkg/status") || strings.HasSuffix(path, "/lib/apk/db/installed") {
		return maxPackageDB
	}
	return maxRead
}

// ReadFile reads a system path. Symlinks are followed, because legitimate
// configuration often lives behind them (for example
// /etc/nginx/sites-enabled), but only a regular file is ever read and the
// open never blocks.
func (l *Live) ReadFile(ctx context.Context, path string) (ReadResult, error) {
	return readRegular(ctx, path, false)
}

// ReadFileNoFollow reads path only if it is a regular file, the final
// component is not a symlink, and no component beneath the first folder a
// non-root user can write is a symlink (see openNoSymlinks). Use it for
// files found under web document roots, which a web user could replace with
// a link to /etc/shadow, or reach through a linked parent folder.
func (l *Live) ReadFileNoFollow(ctx context.Context, path string) (ReadResult, error) {
	return readRegular(ctx, path, true)
}

// NoFollowReader is implemented by systems that can refuse symlinks.
type NoFollowReader interface {
	ReadFileNoFollow(ctx context.Context, path string) (ReadResult, error)
}

// Base returns the System below every wrapper, such as check.Watched. What is
// remembered for one scan is kept for that one.
func Base(s System) System {
	for {
		w, ok := s.(interface{ Unwrap() System })
		if !ok {
			return s
		}
		s = w.Unwrap()
	}
}

// ReadFileNoFollow reads path through s without following a final symlink
// when s supports it. Fakes and the dry-run recorder fall back to ReadFile.
func ReadFileNoFollow(ctx context.Context, s System, path string) (ReadResult, error) {
	if n, ok := s.(NoFollowReader); ok {
		return n.ReadFileNoFollow(ctx, path)
	}
	return s.ReadFile(ctx, path)
}

func readRegular(ctx context.Context, path string, noFollow bool) (ReadResult, error) {
	if err := ctx.Err(); err != nil {
		return ReadResult{}, err
	}
	var f *os.File
	var err error
	if noFollow {
		f, err = openNoSymlinks(path)
	} else {
		f, err = openRead(path, false)
	}
	if err != nil {
		return ReadResult{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ReadResult{}, err
	}
	if !st.Mode().IsRegular() {
		return ReadResult{}, ErrNotRegular
	}
	limit := readLimit(path)
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return ReadResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return ReadResult{}, err
	}
	complete := len(b) <= limit
	if !complete {
		b = b[:limit]
	}
	return ReadResult{Data: b, Complete: complete}, nil
}

func (l *Live) Stat(path string) (FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return FileInfo{}, err
	}
	fi := toInfo(path, st)
	if st.Mode()&fs.ModeSymlink != 0 {
		real, err := filepath.EvalSymlinks(path)
		if err == nil {
			var ts fs.FileInfo
			if ts, err = os.Lstat(real); err == nil {
				t := toInfo(real, ts)
				fi.Target = &t
			}
		}
		fi.Refused = errors.Is(err, fs.ErrPermission)
	}
	return fi, nil
}

func (l *Live) Walk(ctx context.Context, root string, maxFiles int) (WalkResult, error) {
	return l.WalkPrune(ctx, root, maxFiles, nil)
}

// Pruned reports whether a folder path matches one of the prune patterns.
func Pruned(p string, prune []string) bool {
	for _, pat := range prune {
		if ok, _ := filepath.Match(pat, p); ok {
			return true
		}
	}
	return false
}

// WalkPrune lists the regular files under root (see System). The folder is
// opened once and everything beneath it is reached from there, in the order of
// filepath.WalkDir. A folder that is no longer the one that was listed is left
// out, so one swapped for a link during the walk is never followed.
func (l *Live) WalkPrune(ctx context.Context, root string, maxFiles int, prune []string) (WalkResult, error) {
	res := WalkResult{Complete: true}
	top, err := os.Lstat(root)
	if err != nil {
		return WalkResult{}, ctx.Err()
	}
	switch {
	case isPseudoFS(root):
		return res, ctx.Err()
	case top.Mode()&fs.ModeSymlink != 0:
		res.Linked = true
		return res, ctx.Err()
	case !top.IsDir():
		res.Files = []FileInfo{toInfo(root, top)}
		res.Complete = maxFiles > 1
		return res, ctx.Err()
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return WalkResult{}, ctx.Err()
	}
	defer func() { _ = r.Close() }()
	if st, err := r.Stat("."); err != nil {
		return WalkResult{}, ctx.Err()
	} else if !os.SameFile(st, top) {
		return WalkResult{Linked: true}, ctx.Err() // swapped since it was looked at
	}
	held := 0 // entries of the folders on the way down that wait for their turn
	// at is the open folder that rel starts from, dir its full path, and want
	// the folder as it was listed.
	var walk func(at *os.Root, dir, rel string, want fs.FileInfo, depth int) error
	walk = func(at *os.Root, dir, rel string, want fs.FileInfo, depth int) error {
		entries, ok := readFolder(ctx, at, rel, want, maxHeld-held)
		if e := ctx.Err(); e != nil {
			return e
		}
		res.Complete = res.Complete && ok
		held += len(entries)
		defer func() { held -= len(entries) }()
		for _, d := range entries {
			if e := ctx.Err(); e != nil {
				return e
			}
			p := filepath.Join(dir, rel, d.Name())
			if len(p) > maxPath {
				res.Complete = false
				continue
			}
			if !d.IsDir() {
				res.Files = append(res.Files, toInfo(p, d))
				if len(res.Files) >= maxFiles {
					res.Complete = false
					return fs.SkipAll
				}
				continue
			}
			if isPseudoFS(p) || Pruned(p, prune) {
				continue
			}
			// Starting from the folder above is cheaper than from the root.
			// Only so many are held open at a time: all of the first ones,
			// then one in every so many, which keeps a deep tree fast.
			next, nextDir, nextRel := at, dir, filepath.Join(rel, d.Name())
			if depth < 24 || depth%24 == 0 {
				if c, err := at.OpenRoot(nextRel); err == nil {
					next, nextDir, nextRel = c, p, "."
				}
			}
			err := walk(next, nextDir, nextRel, d, depth+1)
			if next != at {
				_ = next.Close()
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	err = walk(r, root, ".", top, 0)
	if errors.Is(err, fs.SkipAll) {
		err = nil
	}
	return res, err
}

// maxPath is the longest path a walk keeps, the kernel's own limit for one
// name. Folders inside folders can go deeper and would fill the memory.
const maxPath = 4096

// maxHeld bounds the folder entries one walk keeps in memory.
var maxHeld = 300000

// readFolder lists the files and folders in rel, sorted by name and without
// links, at most limit of them. ok is false when something was left out, or
// when the folder is no longer the one in want.
func readFolder(ctx context.Context, at *os.Root, rel string, want fs.FileInfo, limit int) (out []fs.FileInfo, ok bool) {
	f, err := openDirIn(at, rel)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !os.SameFile(st, want) {
		return nil, false
	}
	ok = true
	for ctx.Err() == nil {
		entries, err := f.ReadDir(1024)
		for _, d := range entries {
			if d.Type()&fs.ModeSymlink != 0 {
				continue
			}
			st, e := d.Info()
			if e != nil {
				ok = false
				continue
			}
			if len(out) >= limit {
				ok = false
				break
			}
			out = append(out, st)
		}
		if err != nil || !ok && len(out) >= limit {
			ok = ok && errors.Is(err, io.EOF)
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, ok
}

func isPseudoFS(p string) bool {
	for _, x := range []string{"/proc", "/sys", "/dev", "/run", "/snap"} {
		if p == x {
			return true
		}
	}
	return false
}

// commandDirs are the only directories an allow-listed command may be
// started from. exec.Command would otherwise resolve the name through the
// caller's PATH, where a writable directory ahead of /usr/bin could plant a
// fake sshd or iptables (S-01).
var commandDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// ErrNotFound is returned when an allow-listed command is not installed in
// any of the fixed system directories.
var ErrNotFound = errors.New("command not found in /usr/sbin, /usr/bin, /sbin or /bin")

// maxCommandOutput bounds what one command may print into memory (S-03).
const maxCommandOutput = 8 << 20

// resolveCommand returns the absolute path of name inside commandDirs, or
// ErrNotFound. Names with a path separator are refused outright.
func resolveCommand(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, "/\\") {
		return "", ErrNotAllowed
	}
	for _, d := range commandDirs {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", ErrNotFound
}

// Run executes one allow-listed, read-only command from a fixed system
// directory, with a 60 second limit, a bounded output buffer and a grace
// period after the kill so a grandchild holding the pipe cannot stall the
// scan.
func (l *Live) Run(ctx context.Context, name string, args ...string) (string, error) {
	if !IsAllowed(name, args) {
		return "", ErrNotAllowed
	}
	path, err := resolveCommand(name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = 5 * time.Second
	var out boundedBuffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	if out.truncated && err == nil {
		err = errors.New("command output exceeded the 8 MiB limit and was truncated")
	}
	return out.String(), err
}

// boundedBuffer keeps at most maxCommandOutput bytes and drops the rest.
type boundedBuffer struct {
	b         []byte
	truncated bool
}

func (w *boundedBuffer) Write(p []byte) (int, error) {
	room := maxCommandOutput - len(w.b)
	if room <= 0 {
		w.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		w.truncated = true
		p = p[:room]
	}
	w.b = append(w.b, p...)
	return len(p), nil
}
func (w *boundedBuffer) String() string { return string(w.b) }

// ErrTooLarge is returned by ReadLocalFile for a file over its limit.
var ErrTooLarge = errors.New("file is larger than the permitted size")

// ReadLocalFile reads a file the operator named on the command line (a
// report to verify, diff or use as a baseline): the open never blocks, only
// a regular file is read, and at most max bytes are accepted (S-02).
func ReadLocalFile(path string, max int64) ([]byte, error) {
	f, err := openRead(path, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrTooLarge
	}
	return b, nil
}

func (l *Live) HTTPDo(ctx context.Context, r HTTPRequest) (HTTPResponse, error) {
	if err := r.Validate(); err != nil {
		return HTTPResponse{}, err
	}
	method := http.MethodGet
	if r.HeadersOnly {
		method = http.MethodHead
	}
	// The connection always goes to the loopback literal; the vhost is only
	// the Host header and the SNI name, and is never resolved.
	req, err := http.NewRequestWithContext(ctx, method, r.Scheme+"://127.0.0.1:"+r.EffectivePort()+r.Path, nil)
	if err != nil {
		return HTTPResponse{}, err
	}
	req.Host = r.HostHeader()
	req.Header.Set("User-Agent", "OpenVAPT local self-assessment")
	if r.Origin {
		req.Header.Set("Origin", ProbeOrigin)
	}
	tr := l.client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, ServerName: r.Vhost} // #nosec G402 -- inspecting the local site, including broken certificates, is the purpose
	c := *l.client
	c.Transport = tr
	resp, err := c.Do(req)
	if err != nil {
		return HTTPResponse{}, err
	}
	defer resp.Body.Close()
	out := HTTPResponse{Status: resp.StatusCode, Header: resp.Header, Cookies: resp.Cookies()}
	if !r.HeadersOnly {
		// One byte more than the cap tells a body of exactly that size
		// from a longer one.
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBody+1))
		out.Truncated = err != nil || len(b) > maxHTTPBody
		out.Body = string(b[:min(len(b), maxHTTPBody)])
	}
	return out, nil
}

// LegacyProbeSuites returns every TLS 1.0 to 1.2 cipher suite crypto/tls
// implements, including the ones it no longer offers by default (RSA key
// exchange, 3DES, RC4, CBC with SHA-1). Old-protocol probes offer all of
// them, so a server that only speaks those suites is not mistaken for one
// that refuses the protocol. Export, NULL and anonymous suites are not
// implemented by crypto/tls and can never be offered.
func LegacyProbeSuites() []uint16 {
	var out []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, c := range list {
			for _, v := range c.SupportedVersions {
				if v < tls.VersionTLS13 {
					out = append(out, c.ID)
					break
				}
			}
		}
	}
	return out
}

func (l *Live) TLS(ctx context.Context, port, serverName string, minV, maxV uint16) (TLSInfo, error) {
	var suites []uint16
	if maxV < tls.VersionTLS12 {
		// Go's default list omits RSA key exchange and 3DES, the only
		// suites some TLS 1.0 and 1.1 servers have.
		suites = LegacyProbeSuites()
	}
	return l.tls(ctx, port, serverName, minV, maxV, suites, nil)
}

func (l *Live) TLSWithCiphers(ctx context.Context, port, serverName string, cipherSuites []uint16) (TLSInfo, error) {
	return l.tls(ctx, port, serverName, tls.VersionTLS12, tls.VersionTLS12, cipherSuites, nil)
}

func (l *Live) TLSWithGroups(ctx context.Context, port, serverName string, groups []tls.CurveID) (TLSInfo, error) {
	if len(groups) == 0 {
		return TLSInfo{}, ErrBadRequest
	}
	return l.tls(ctx, port, serverName, tls.VersionTLS13, tls.VersionTLS13, nil, groups)
}

func (l *Live) tls(ctx context.Context, port, serverName string, minV, maxV uint16, cipherSuites []uint16, groups []tls.CurveID) (TLSInfo, error) {
	if !ValidPort(port) {
		return TLSInfo{}, ErrBadRequest
	}
	d := scope.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", "127.0.0.1:"+port)
	if err != nil {
		return TLSInfo{}, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
	return clientHandshake(ctx, raw, serverName, minV, maxV, cipherSuites, groups)
}

// clientHandshake performs a TLS handshake over raw and describes the result.
func clientHandshake(ctx context.Context, raw net.Conn, serverName string, minV, maxV uint16, cipherSuites []uint16, groups []tls.CurveID) (TLSInfo, error) {
	cfg := &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MinVersion: minV, MaxVersion: maxV, CipherSuites: cipherSuites, CurvePreferences: groups} // #nosec G402 -- deliberately probes weak or invalid TLS on 127.0.0.1
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return TLSInfo{}, err
	}
	st := conn.ConnectionState()
	info := TLSInfo{Version: st.Version, Cipher: st.CipherSuite, Group: st.CurveID}
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		info.NotBefore = c.NotBefore
		info.NotAfter = c.NotAfter
		info.OCSPServers = c.OCSPServer
		info.Subject = c.Subject.CommonName
		info.PublicKeyAlgorithm = c.PublicKeyAlgorithm.String()
		info.SignatureAlgorithm = c.SignatureAlgorithm.String()
		switch k := c.PublicKey.(type) {
		case *rsa.PublicKey:
			info.PublicKeyBits = k.N.BitLen()
		case *ecdsa.PublicKey:
			info.PublicKeyBits = k.Curve.Params().BitSize
		}
		info.DNSNames = c.DNSNames
		info.SelfSigned = c.Issuer.String() == c.Subject.String()
		roots, rootErr := x509.SystemCertPool()
		if rootErr == nil {
			intermediates := x509.NewCertPool()
			for _, cert := range st.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			_, verifyErr := c.Verify(x509.VerifyOptions{DNSName: serverName, Roots: roots, Intermediates: intermediates})
			info.Trusted = verifyErr == nil
			if verifyErr != nil {
				info.TrustError = verifyErr.Error()
			}
		} else {
			info.TrustError = rootErr.Error()
		}
	}
	return info, nil
}
