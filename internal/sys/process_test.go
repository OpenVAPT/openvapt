package sys

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestReadlinkOnlyOpensProcessLinks(t *testing.T) {
	var dry bytes.Buffer
	systems := map[string]System{"live": NewLive(), "fake": &Fake{}, "recorder": &Recorder{W: &dry}}
	for _, p := range []string{
		"/etc/passwd", "/proc/self/exe", "/proc/1/environ", "/proc/1/cwd", "/proc/1/root", "/proc/0/exe",
		"/proc/1/fd/", "/proc/1/fd/x", "/proc/1/exe/", "/proc/1/../1/exe", "proc/1/exe", "/proc/1/exe\n",
	} {
		for name, s := range systems {
			if _, err := s.Readlink(p); !errors.Is(err, ErrNotAllowed) {
				t.Errorf("%s: Readlink(%q) = %v, want ErrNotAllowed", name, p, err)
			}
		}
	}
	if _, err := NewLive().Readlink("/proc/" + strconv.Itoa(os.Getpid()) + "/exe"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("this program itself: %v, want ErrNotExist", err)
	}
}

func TestStatInStaysInTheFolder(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(top, "home")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(home, ".aws"), 0o755))
	must(os.WriteFile(filepath.Join(home, ".aws/credentials"), nil, 0o600))
	must(os.WriteFile(filepath.Join(top, "outside"), nil, 0o644))
	must(os.Symlink(".aws/credentials", filepath.Join(home, "inside")))
	must(os.Symlink("../outside", filepath.Join(home, "relative")))
	must(os.Symlink(filepath.Join(top, "outside"), filepath.Join(home, "absolute")))
	must(os.Symlink("..", filepath.Join(home, ".kube")))
	must(os.Symlink("nothing", filepath.Join(home, "broken")))
	s := NewLive()
	for rel, want := range map[string]error{
		".aws/credentials": nil, "inside": nil,
		"relative": ErrOutside, "absolute": ErrOutside, ".kube/outside": ErrOutside, "../outside": ErrOutside,
		"broken": fs.ErrNotExist, "missing": fs.ErrNotExist, ".aws/credentials/x": fs.ErrNotExist,
	} {
		st, err := s.StatIn(home, rel)
		if !errors.Is(err, want) {
			t.Errorf("StatIn(%s) = %v, want %v", rel, err, want)
		}
		if want == nil && (st.Mode.Perm() != 0o600 || st.Path != filepath.Join(home, rel)) {
			t.Errorf("StatIn(%s) = %+v", rel, st)
		}
	}
	if _, err := s.StatIn(filepath.Join(top, "gone"), "x"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing folder: %v", err)
	}
	pipe := filepath.Join(top, "pipe")
	must(syscall.Mkfifo(pipe, 0o600))
	for _, notFolder := range []string{pipe, filepath.Join(top, "outside")} {
		if _, err := s.StatIn(notFolder, "x"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v", notFolder, err)
		}
	}
}

func TestFileCapsRefusesLinksAndFolders(t *testing.T) {
	s := NewLive()
	dir := t.TempDir()
	file, link := filepath.Join(dir, "f"), filepath.Join(dir, "l")
	if err := os.WriteFile(file, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" {
		if _, err := s.FileCaps(file); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("not Linux: %v", err)
		}
		return
	}
	// The file has mode 0000: the attribute is read without opening it.
	if b, err := s.FileCaps(file); b != nil || err != nil {
		t.Errorf("file without capabilities = %v, %v", b, err)
	}
	for _, p := range []string{link, dir} {
		if _, err := s.FileCaps(p); !errors.Is(err, ErrNotRegular) {
			t.Errorf("FileCaps(%s) = %v, want ErrNotRegular", p, err)
		}
	}
	if _, err := s.FileCaps(filepath.Join(dir, "gone")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}

func TestFakeHostReads(t *testing.T) {
	f := &Fake{
		Links: map[string]string{"/proc/7/exe": "/usr/sbin/x"},
		Infos: map[string]FileInfo{
			"/h":     {Path: "/h", Mode: fs.ModeDir | 0o755, IsDir: true},
			"/h/a":   {Path: "/h/a", Mode: 0o600},
			"/h/in":  {Mode: fs.ModeSymlink | 0o777, Target: &FileInfo{Path: "/h/a"}},
			"/h/out": {Mode: fs.ModeSymlink | 0o777, Target: &FileInfo{Path: "/dev/null"}},
		},
		Denied: map[string]bool{"/no": true, "/proc/8/exe": true},
	}
	if m, _ := f.Glob("/proc/[0-9]*/exe"); strings.Join(m, " ") != "/proc/7/exe" {
		t.Errorf("Glob does not list links: %v", m)
	}
	for _, c := range []struct {
		root, rel string
		want      error
	}{{"/h", "a", nil}, {"/h", "in", nil}, {"/h", "out", ErrOutside}, {"/h", "b", fs.ErrNotExist}, {"/gone", "a", fs.ErrNotExist}, {"/no", "a", fs.ErrPermission}} {
		if _, err := f.StatIn(c.root, c.rel); !errors.Is(err, c.want) {
			t.Errorf("StatIn(%s, %s) = %v, want %v", c.root, c.rel, err, c.want)
		}
	}
	if _, err := f.Readlink("/proc/8/exe"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("denied link: %v", err)
	}
}
