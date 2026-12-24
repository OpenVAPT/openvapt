package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/openvapt/openvapt/internal/engine"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/sys"
)

// opLog wraps a lab Fake and records every operation the checks perform.
type opLog struct {
	*sys.Fake
	mu  sync.Mutex
	ops map[string]bool
}

func (o *opLog) add(kind, what string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ops[kind+" "+strings.NewReplacer("\t", `\t`, "\n", `\n`).Replace(what)] = true
}
func (o *opLog) ReadFile(ctx context.Context, p string) (sys.ReadResult, error) {
	o.add("read", p)
	return o.Fake.ReadFile(ctx, p)
}
func (o *opLog) ReadFileNoFollow(ctx context.Context, p string) (sys.ReadResult, error) {
	o.add("read", p)
	return o.Fake.ReadFileNoFollow(ctx, p)
}
func (o *opLog) Stat(p string) (sys.FileInfo, error) { o.add("stat", p); return o.Fake.Stat(p) }
func (o *opLog) Glob(p string) ([]string, error)     { o.add("glob", p); return o.Fake.Glob(p) }
func (o *opLog) StatIn(root, rel string) (sys.FileInfo, error) {
	o.add("stat", path.Join(root, rel))
	return o.Fake.StatIn(root, rel)
}
func (o *opLog) Readlink(p string) (string, error) { o.add("link", p); return o.Fake.Readlink(p) }
func (o *opLog) FileCaps(p string) ([]byte, error) { o.add("xattr", p); return o.Fake.FileCaps(p) }
func (o *opLog) Walk(ctx context.Context, root string, n int) (sys.WalkResult, error) {
	o.add("walk", root)
	return o.Fake.Walk(ctx, root, n)
}
func (o *opLog) WalkPrune(ctx context.Context, root string, n int, prune []string) (sys.WalkResult, error) {
	o.add("walk", root)
	return o.Fake.WalkPrune(ctx, root, n, prune)
}
func (o *opLog) Run(ctx context.Context, name string, args ...string) (string, error) {
	o.add("run", strings.Join(append([]string{name}, args...), " "))
	return o.Fake.Run(ctx, name, args...)
}
func (o *opLog) HTTPDo(ctx context.Context, req sys.HTTPRequest) (sys.HTTPResponse, error) {
	method, extra := "GET", ""
	if req.HeadersOnly {
		method, extra = "HEAD", ", headers only, no body"
	}
	if req.Origin {
		extra += ", Origin: " + sys.ProbeOrigin
	}
	// As the dry run prints it, with <site> for the site name. The scheme
	// and port come from the site's own configuration.
	o.add("http", fmt.Sprintf("%s 127.0.0.1%s (Host: <site>%s)", method, req.Path, extra))
	return o.Fake.HTTPDo(ctx, req)
}
func (o *opLog) TLS(ctx context.Context, port, sni string, minV, maxV uint16) (sys.TLSInfo, error) {
	o.add("tls", "127.0.0.1:"+port+" (SNI "+sni+")")
	return o.Fake.TLS(ctx, port, sni, minV, maxV)
}
func (o *opLog) TLSWithCiphers(ctx context.Context, port, sni string, suites []uint16) (sys.TLSInfo, error) {
	o.add("tls", "127.0.0.1:"+port+" (SNI "+sni+")")
	return o.Fake.TLSWithCiphers(ctx, port, sni, suites)
}
func (o *opLog) TLSWithGroups(ctx context.Context, port, sni string, groups []tls.CurveID) (sys.TLSInfo, error) {
	o.add("tls", "127.0.0.1:"+port+" (SNI "+sni+")")
	return o.Fake.TLSWithGroups(ctx, port, sni, groups)
}
func (o *opLog) StartTLS(ctx context.Context, port, sni string, minV, maxV uint16, suites []uint16) (sys.MailTLS, error) {
	o.add("tls", "STARTTLS 127.0.0.1:"+port)
	return o.Fake.StartTLS(ctx, port, sni, minV, maxV, suites)
}

// dryRunListing is the dry run output as a test reads it: the full text, and
// each listed operation by kind with its condition and limits removed.
type dryRunListing struct {
	text  string
	lines map[string][]string // kind -> what
}

func dryRun(t *testing.T) dryRunListing {
	t.Helper()
	var buf bytes.Buffer
	writeDryRun(context.Background(), &buf, engine.Options{})
	d := dryRunListing{text: buf.String(), lines: map[string][]string{}}
	listed := d.text[:strings.Index(d.text, dryRunPatterns)]
	for _, l := range strings.Split(listed, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "read", "stat", "link", "xattr", "glob", "walk", "run", "http", "tls":
		case "DENY":
			t.Errorf("the dry run lists an operation the allow-list refuses: %s", l)
			continue
		default:
			continue
		}
		what := strings.Join(f[1:], " ")
		for _, cut := range []string{" (only when ", " (max "} {
			if i := strings.Index(what, cut); i >= 0 {
				what = what[:i]
			}
		}
		d.lines[f[0]] = append(d.lines[f[0]], what)
	}
	return d
}

// lists reports whether the dry run lists what under one of the kinds,
// either exactly or through a line that holds a star pattern.
func (d dryRunListing) lists(what string, kinds ...string) bool {
	for _, k := range kinds {
		for _, l := range d.lines[k] {
			if l == what {
				return true
			}
			if strings.Contains(l, "*") && strings.HasPrefix(what, "/") {
				if ok, _ := path.Match(l, what); ok {
					return true
				}
			}
		}
	}
	return false
}

var (
	unitDropInRe  = regexp.MustCompile(`^/(etc|run|lib|usr/lib|usr/local/lib)/systemd/system/[^/]+\.d(/[^/]+)?$`)
	programDirRe  = regexp.MustCompile(`^(/usr)?(/local)?/s?bin(/[^/]+)?$|^/usr/lib/systemd/[^/]+$|/bin/[^/]+$`)
	homeFileRe    = regexp.MustCompile(`^/root$|/(\.rhosts|\.shosts|\.netrc|\.ssh|\.ssh/id_[^/]*|\.ssh/authorized_keys)$`)
	systemctlRe   = regexp.MustCompile(`^systemctl (is-active|is-enabled) \S+$`)
	tlsLoopbackRe = regexp.MustCompile(`^127\.0\.0\.1:\d+ `)
)

// endsInListedName reports whether p ends in one of dryRunDocRootNames.
func endsInListedName(p string) bool {
	parts := strings.Split(p, "/")
	for _, n := range dryRunDocRootNames {
		k := strings.Count(n, "/") + 1
		if k >= len(parts) {
			continue
		}
		if ok, _ := path.Match(n, strings.Join(parts[len(parts)-k:], "/")); ok {
			return true
		}
	}
	return false
}

// homeSecret reports whether p ends in one of the credential or history files
// that dryRunPatterns names for home folders.
func homeSecret(p string) bool {
	i := strings.Index(p, "/.")
	return i >= 0 && strings.Contains(strings.Join(strings.Fields(dryRunPatterns), " "), " "+p[i+1:]+",")
}

func underAny(p string, roots ...string) bool {
	for _, r := range roots {
		if strings.HasPrefix(p, r) {
			return true
		}
	}
	return false
}

// dryRunFamilies are the operations a dry run cannot list one by one,
// because they are built from what the machine holds. Each family must be
// named in dryRunPatterns with the phrase given here.
var dryRunFamilies = []struct {
	name, phrase string
	match        func(kind, what string) bool
}{
	{"files under each web document root", "files under each web document root", func(k, w string) bool {
		return (k == "read" || k == "stat" || k == "glob") && underAny(w, "/var/www/", "/srv/", "/opt/", "/home/") && endsInListedName(w)
	}},
	{"walks of each web document root", "under each web document root", func(k, w string) bool {
		return k == "walk" && underAny(w, "/var/www/", "/srv/", "/opt/", "/home/")
	}},
	{"systemd unit drop-in folders", "the drop-in folder of each systemd unit found", func(k, w string) bool {
		return (k == "read" || k == "stat" || k == "glob") && unitDropInRe.MatchString(w)
	}},
	{"programs of systemd units and PATH folders", "the program each systemd unit starts, and each folder named in a PATH", func(k, w string) bool {
		return k == "stat" && programDirRe.MatchString(w)
	}},
	{"files in account home folders", "in the home folder of each account in /etc/passwd", func(k, w string) bool {
		return (k == "stat" || k == "glob") && homeFileRe.MatchString(w) || k == "read" && w == "/root/.ssh/authorized_keys"
	}},
	{"credential and history files", "also in those home folders, owner and permissions only", func(k, w string) bool {
		return k == "stat" && homeSecret(w)
	}},
	{"file capabilities", "of the executable files found in the walks of", func(k, w string) bool {
		return k == "xattr" && underAny(w, "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/")
	}},
	{"Tomcat installations", "in each Tomcat installation found", func(k, w string) bool {
		return (k == "read" || k == "stat") && strings.Contains(w, "/tomcat")
	}},
	{"loopback TLS handshakes", "handshakes with 127.0.0.1", func(k, w string) bool {
		return k == "tls" && tlsLoopbackRe.MatchString(w)
	}},
	{"unit state queries", "systemctl is-active <unit> and systemctl is-enabled <unit>", func(k, w string) bool {
		return k == "run" && systemctlRe.MatchString(w)
	}},
}

// The dry run is what a user and the legal documents rely on to know what a
// scan reads, runs and sends. Every operation the checks perform on the two
// labs must be in it: listed exactly, matched by a listed pattern, or part of
// a family that the closing text names.
func TestDryRunCoversLabOperations(t *testing.T) {
	d := dryRun(t)
	for _, f := range dryRunFamilies {
		if !strings.Contains(strings.Join(strings.Fields(dryRunPatterns), " "), f.phrase) {
			t.Errorf("family %q is not named in dryRunPatterns (want the phrase %q)", f.name, f.phrase)
		}
	}
	used := map[string]bool{}
	for name, fake := range map[string]*sys.Fake{"vulnerable": lab.Vulnerable(), "hardened": lab.Hardened()} {
		o := &opLog{Fake: fake, ops: map[string]bool{}}
		engine.Run(context.Background(), o, engine.Options{})
		if len(o.ops) < 500 {
			t.Fatalf("%s lab: only %d operations recorded; the recorder is not wired in", name, len(o.ops))
		}
		var missing []string
	ops:
		for op := range o.ops {
			kind, what, _ := strings.Cut(op, " ")
			kinds := []string{kind}
			switch kind {
			case "read":
				kinds = []string{"read", "glob"}
			case "stat":
				kinds = []string{"stat", "glob"}
			}
			if d.lists(what, kinds...) {
				continue
			}
			for _, f := range dryRunFamilies {
				if f.match(kind, what) {
					used[f.name] = true
					continue ops
				}
			}
			missing = append(missing, op)
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("%s lab: %d operation(s) are not in the dry run output; add a conditionalOps entry in the check package, or a family here and in dryRunPatterns:\n  %s", name, len(missing), strings.Join(missing, "\n  "))
		}
	}
	for _, f := range dryRunFamilies {
		if !used[f.name] {
			t.Errorf("family %q matched no lab operation; remove it or fix its pattern", f.name)
		}
	}
}

// Every command on the allow-list of package sys must be in the dry run
// output (fixed, conditional or by pattern), so the dry run cannot miss a
// command a real scan is able to run.
func TestDryRunListsEveryAllowedCommand(t *testing.T) {
	d := dryRun(t)
	text := strings.Join(strings.Fields(d.text), " ")
	list := sys.AllowList()
	if len(list) < 15 {
		t.Fatalf("allow-list has only %d entries", len(list))
	}
	for _, a := range list {
		cmd := strings.NewReplacer("\t", `\t`, "\n", `\n`).Replace(strings.Join(a, " "))
		if !strings.Contains(text, "run "+strings.Join(strings.Fields(cmd), " ")) {
			t.Errorf("allow-listed command is not in the dry run output: %s", cmd)
		}
	}
}

// notOperations are absolute paths in the check sources that are never
// read, listed or run: they are values compared with what a file holds.
var notOperations = map[string]string{
	"/bin/false": "install target matched in modprobe configuration", "/bin/true": "install target matched in modprobe configuration",
	"/usr/bin/false": "install target matched in modprobe configuration", "/usr/bin/true": "install target matched in modprobe configuration",
	"/bin/kmod": "program path matched in audit rules", "/usr/bin/kmod": "program path matched in audit rules",
	"/sbin/insmod": "program path matched in audit rules", "/sbin/modprobe": "program path matched in audit rules", "/usr/sbin/modprobe": "program path matched in audit rules",
	"/usr/local/bin": "host path matched in container mounts", "/var/lib/containerd": "host path matched in container mounts",
	"/run/rsyslog/additional-log-sockets.conf": "include target matched in the rsyslog configuration",
	"/opt/containerd":                          "closed folder left out of the project search", "/opt/containerd/": "closed folder left out of the project search",
	"/dev/null": "value matched in unit and login settings",
	"/dev/shm/": "folder prefix matched against unit program paths", "/tmp/": "folder prefix matched against unit program paths", "/var/tmp/": "folder prefix matched against unit program paths",
	"/etc/hostname": "mount point matched in /proc/self/mountinfo", "/etc/hosts": "mount point matched in /proc/self/mountinfo and watch target matched in audit rules", "/etc/resolv.conf": "mount point matched in /proc/self/mountinfo",
	"/etc/localtime": "watch target matched in audit rules", "/var/log/btmp": "watch target matched in audit rules", "/var/log/wtmp": "watch target matched in audit rules",
	"/var/log/lastlog": "watch target matched in audit rules", "/var/log/faillock": "watch target matched in audit rules", "/var/log/faillog": "watch target matched in audit rules",
	"/var/log/tallylog": "watch target matched in audit rules", "/var/run/faillock": "watch target matched in audit rules",
	"/etc/apparmor": "watch target matched in audit rules", "/etc/apparmor.d": "watch target matched in audit rules",
	"/usr/bin/chcon": "program path matched in audit rules", "/usr/bin/setfacl": "program path matched in audit rules", "/usr/sbin/usermod": "program path matched in audit rules",
	"/run/podman/podman.sock": "mount source matched in a container's configuration", "/var/run/podman/podman.sock": "mount source matched in a container's configuration",
	"/etc/sysctl.d/99-sysctl.conf":    "file name compared with the drop-in list already read",
	"/run/openvapt/lab-snapshot.json": "honoured only on the in-memory lab, never on a real machine",
	"/usr/lib/ssl/":                   "folder prefix that limits which OpenSSL include files are followed",
	"/lib64/":                         "folder prefix compared with the program files of running processes",
	"/usr/lib32/":                     "folder prefix compared with the program files of running processes",
	"/usr/lib64/":                     "folder prefix compared with the program files of running processes",
	"/usr/libexec/":                   "folder prefix compared with the program files of running processes",
	"/usr/libx32/":                    "folder prefix compared with the program files of running processes",
}

// setuidHelperDirRe matches the folders of known setuid helper programs that
// HOST-FS checks compare walk results with; they are never opened.
var setuidHelperDirRe = regexp.MustCompile(`^/usr/(lib|libexec)/[a-z0-9.-]+$`)

var absPathRe = regexp.MustCompile(`^/(etc|proc|sys|var|usr|run|lib|lib64|root|boot|opt|srv|home|dev|bin|sbin|tmp|snap)(/[^\s:]*)?$`)

// The labs cannot reach every branch, so this test reads the check sources:
// every absolute path written there as a whole string must appear in the dry
// run output, unless it is a value that is only compared (notOperations).
func TestDryRunNamesEveryPathInTheChecks(t *testing.T) {
	d := dryRun(t)
	seen := map[string]bool{}
	var missing []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join("..", "..", "internal", "checks"), func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			v, err := strconv.Unquote(lit.Value)
			if err != nil || !absPathRe.MatchString(v) || seen[v] {
				return true
			}
			seen[v] = true
			if notOperations[v] != "" || strings.Contains(d.text, v) {
				return true
			}
			if setuidHelperDirRe.MatchString(v) && strings.HasSuffix(p, "files_mounts.go") {
				return true
			}
			missing = append(missing, fmt.Sprintf("%s (%s:%d)", v, filepath.Base(p), fset.Position(lit.Pos()).Line))
			return true
		})
		return nil
	})
	if err != nil || len(seen) < 300 {
		t.Fatalf("could not read the check sources: %v (%d paths)", err, len(seen))
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%d path(s) in the checks are not in the dry run output; add a conditionalOps entry in that package, or an entry in notOperations when the path is only compared:\n  %s", len(missing), strings.Join(missing, "\n  "))
	}
	for v := range notOperations {
		if !seen[v] {
			t.Errorf("notOperations entry %s is no longer in the check sources; remove it", v)
		}
		if strings.Contains(d.text, "  "+v+"\n") {
			t.Errorf("notOperations entry %s is listed by the dry run as an operation; remove it from notOperations", v)
		}
	}
}

// Each conditional operation carries its condition, and the three parts of
// the output appear in order.
func TestDryRunStructure(t *testing.T) {
	d := dryRun(t)
	i, j, k := strings.Index(d.text, "Fixed operations:"), strings.Index(d.text, dryRunConditional), strings.Index(d.text, dryRunPatterns)
	if i < 0 || j < i || k < j {
		t.Fatalf("dry run parts out of order: %d %d %d", i, j, k)
	}
	n := 0
	for _, l := range strings.Split(d.text[j+len(dryRunConditional):k], "\n") {
		if l == "" {
			continue
		}
		n++
		if !strings.Contains(l, " (only when ") {
			t.Errorf("conditional operation without its condition: %q", l)
		}
	}
	if n < 40 {
		t.Errorf("only %d conditional operations listed", n)
	}
	for _, want := range []string{"/etc/nsswitch.conf", "/etc/containers/policy.json", "/etc/default/prometheus", "/etc/ssl/openssl.cnf", "/proc/net/ipv6_route", "/var/lib/docker/overlay2/*/diff/var/lib/dpkg/status"} {
		if !strings.Contains(d.text, want) {
			t.Errorf("dry run does not list %s", want)
		}
	}
}
