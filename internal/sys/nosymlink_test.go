//go:build unix

package sys

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// docroot returns a folder a non-root user can write, like a web document
// root owned by the site user. The explicit chmod keeps the test meaningful
// when it runs as root in a root-only temporary folder.
func docroot(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(d, "www")
	if err := os.Mkdir(root, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o777); err != nil { // #nosec G302 -- deliberately untrusted test folder
		t.Fatal(err)
	}
	return root
}

// m4: a symlink in ANY component beneath the first folder a non-root user
// can write is refused, not only in the last one.
func TestNoFollowRefusesSymlinkedParent(t *testing.T) {
	root := docroot(t)
	secretDir := filepath.Join(filepath.Dir(root), "etc")
	if err := os.Mkdir(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretDir, ".env"), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "real", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "real", "deep", ".env"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	// app -> ../etc (escapes the root) and inner -> real (stays inside).
	if err := os.Symlink(secretDir, filepath.Join(root, "app")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(root, "inner")); err != nil {
		t.Fatal(err)
	}
	l, ctx := NewLive(), context.Background()
	for _, p := range []string{filepath.Join(root, "app", ".env"), filepath.Join(root, "inner", "deep", ".env")} {
		if r, err := ReadFileNoFollow(ctx, l, p); err == nil {
			t.Errorf("read through a symlinked parent: %s -> %q", p, r.Data)
		} else if !errors.Is(err, ErrNotRegular) {
			t.Errorf("%s: want ErrNotRegular, got %v", p, err)
		}
	}
	if r, err := ReadFileNoFollow(ctx, l, filepath.Join(root, "real", "deep", ".env")); err != nil || string(r.Data) != "ok" {
		t.Errorf("a plain file beneath the root must still be read: %q %v", r.Data, err)
	}
	// The ordinary read still follows links, as system configuration needs.
	if r, err := l.ReadFile(ctx, filepath.Join(root, "inner", "deep", ".env")); err != nil || string(r.Data) != "ok" {
		t.Errorf("ReadFile must follow links: %q %v", r.Data, err)
	}
}

// m4: a FIFO and a character device at a scanned path are refused without
// blocking and without being read.
func TestNoFollowRefusesFIFOAndDevice(t *testing.T) {
	root := docroot(t)
	fifo := filepath.Join(root, "wp-config.php")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo unsupported:", err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(root, ".env")); err != nil {
		t.Fatal(err)
	}
	l := NewLive()
	for _, p := range []string{fifo, filepath.Join(root, ".env"), "/dev/zero"} {
		done := make(chan error, 1)
		go func() { _, err := ReadFileNoFollow(context.Background(), l, p); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegular) {
				t.Errorf("%s: want ErrNotRegular, got %v", p, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: read blocked", p)
		}
	}
	// The following read of /dev/zero is refused too, and never fills memory.
	if _, err := l.ReadFile(context.Background(), "/dev/zero"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("ReadFile(/dev/zero): want ErrNotRegular, got %v", err)
	}
}

// Links placed by root in root-only folders (a relocated /var/www) are
// still followed on the way to the first user-writable folder.
func TestUntrustedAnchor(t *testing.T) {
	root := docroot(t)
	anchor, rest, _, err := untrustedAnchor(filepath.Join(root, "a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	if st, e := os.Stat(anchor); e != nil || trustedDir(st) {
		t.Errorf("anchor %q must be a folder a non-root user can write", anchor)
	}
	if len(rest) < 2 || rest[len(rest)-1] != "b" {
		t.Errorf("rest = %v", rest)
	}
	if _, err := openNoSymlinks("relative/path"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("relative path: %v", err)
	}
}

// Coordinator item 0: Live.Stat reports a link's target, and Effective picks
// the metadata permission checks must judge.
func TestStatSymlinkTarget(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "real.conf")
	if err := os.WriteFile(target, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	link, broken := filepath.Join(d, "link.conf"), filepath.Join(d, "broken.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(d, "missing"), broken); err != nil {
		t.Fatal(err)
	}
	l := NewLive()
	fi, err := l.Stat(link)
	if err != nil || fi.Mode&fs.ModeSymlink == 0 || fi.Target == nil {
		t.Fatalf("link: %+v %v", fi, err)
	}
	if eff, ok := fi.Effective(); !ok || eff.Mode.Perm() != 0o640 || filepath.Base(eff.Path) != "real.conf" {
		t.Errorf("Effective of a link = %+v %v", eff, ok)
	}
	if fi, err := l.Stat(broken); err != nil || fi.Target != nil {
		t.Errorf("broken link: %+v %v", fi, err)
	} else if _, ok := fi.Effective(); ok {
		t.Error("a broken link has nothing to judge")
	}
	if fi, _ := l.Stat(target); fi.Target != nil {
		t.Error("a regular file has no Target")
	} else if eff, ok := fi.Effective(); !ok || eff.Path != target {
		t.Errorf("Effective of a file = %+v %v", eff, ok)
	}
}
