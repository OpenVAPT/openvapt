package sys

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func TestGlobMatchesStandardLibrary(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"a/x/app.yml", "a/y/app.yml", "b/x/app.yml", "b/.hid/app.yml", "b/file", "c[1]/x/app.yml", "conf/1.conf", "conf/2.conf", "conf/3.txt"} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"linkdir": "a", "dangling": "none", "conf/4.conf": "none", "loop": "loop"} {
		if err := os.Symlink(filepath.Join(root, target), filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	l := NewLive()
	for _, pat := range []string{"/*/*/app.yml", "/*/app.yml", "/*/*", "/*", "/conf/*.conf", "/conf/1.conf", "/none", "/none/*", "/b/file/*", "/[ab]/?/app.yml", `/c\[1\]/x/*`, "/*/x/app.*", "/linkdir/*/app.yml"} {
		want, _ := filepath.Glob(root + pat)
		for i := 0; i < 2; i++ { // the second run uses the remembered folders
			got, err := l.Glob(root + pat)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s run %d: got %v (%v), want %v", pat, i, got, err, want)
			}
		}
	}
	if _, err := l.Glob("/etc/[a"); err == nil {
		t.Error("a malformed pattern must be reported")
	}
}

// A folder with very many files must cost neither time nor memory again for
// every name a check looks for.
func TestGlobStaysSmallOnHugeFolders(t *testing.T) {
	root := t.TempDir()
	big := filepath.Join(root, "user", "mail")
	if err := os.MkdirAll(big, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5000; i++ {
		if err := os.WriteFile(filepath.Join(big, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l := NewLive()
	pat := root + "/*/*/*/compose.yml"
	if m, err := l.Glob(pat); err != nil || len(m) != 0 {
		t.Fatal(m, err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 20; i++ {
		if _, err := l.Glob(pat); err != nil {
			t.Fatal(err)
		}
	}
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 1<<20 {
		t.Errorf("20 repeated searches allocated %d bytes", used)
	}
}

// A project created after a folder was remembered must still be found.
func TestGlobSeesNewFolders(t *testing.T) {
	root := t.TempDir()
	make := func(p string) {
		if err := os.MkdirAll(filepath.Join(root, p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p, "app.yml"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	make("a")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(root, old, old); err != nil {
		t.Fatal(err)
	}
	l := NewLive()
	for want, p := range []string{"", "b", "c"} {
		if p != "" {
			make(p)
		}
		if m, err := l.Glob(root + "/*/app.yml"); err != nil || len(m) != want+1 {
			t.Errorf("after %q: %v %v", p, m, err)
		}
	}
}

// A search says when it stopped early, and remembers only so much.
func TestGlobStopsAtItsLimit(t *testing.T) {
	limit := maxGlob
	maxGlob = 5
	defer func() { maxGlob = limit }()
	root := t.TempDir()
	for i := range 8 {
		if err := os.MkdirAll(filepath.Join(root, "p"+strconv.Itoa(i), "x"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	l := NewLive()
	// Several folders together count as one search.
	for i := range 4 {
		for j := range 4 {
			if err := os.MkdirAll(filepath.Join(root, "p"+strconv.Itoa(i), "x", strconv.Itoa(j)), 0o750); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, pat := range []string{"/*", "/*/x", "/p[0-1]/x/*", "/p[0-1]/x/*/none"} {
		m, err := l.Glob(root + pat)
		if cut := errors.Is(err, ErrTooMany); len(m) > 5 || !cut {
			t.Errorf("%s: %d matches, err %v", pat, len(m), err)
		}
	}
	if l.CutSearches() != 4 {
		t.Errorf("%d searches counted as cut", l.CutSearches())
	}
	if m, err := l.Glob(root + "/p1/*"); err != nil || len(m) != 1 {
		t.Errorf("a small search failed: %v %v", m, err)
	}
	if n := l.remembered.Load(); n > 0 && n <= 5 {
		return
	}
	kept := 0
	l.folders.Range(func(_, v any) bool { kept += len(v.(folderList).names) + 1; return true })
	if kept > 5 {
		t.Errorf("%d names are remembered", kept)
	}
}

// A link that is switched to another folder with the same modification time
// must not bring back the names of the first one.
func TestGlobSeesASwitchedLink(t *testing.T) {
	root := t.TempDir()
	same := time.Now().Add(-time.Hour)
	for _, d := range []string{"v1/a", "v2/b"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filepath.Dir(filepath.Join(root, d)), same, same); err != nil {
			t.Fatal(err)
		}
	}
	cur := filepath.Join(root, "cur")
	l := NewLive()
	for _, x := range [][2]string{{"v1", "a"}, {"v2", "b"}} {
		_ = os.Remove(cur)
		if err := os.Symlink(filepath.Join(root, x[0]), cur); err != nil {
			t.Fatal(err)
		}
		if m, _ := l.Glob(cur + "/*/."); len(m) != 1 || filepath.Base(filepath.Dir(m[0])) != x[1] {
			t.Errorf("%s: %v", x[0], m)
		}
	}
}

func TestGlobNamesAFolderItMayNotList(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may list every folder")
	}
	root := t.TempDir()
	for _, d := range []string{"open", "shut"} {
		if err := os.MkdirAll(filepath.Join(root, d, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, d, "sub", "a.conf"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shut := filepath.Join(root, "shut")
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shut, 0o700) }) // #nosec G302 -- a test folder
	l := NewLive()
	for _, pat := range []string{"/*/*/a.conf", "/*/sub/a.conf"} {
		got, err := l.Glob(root + pat)
		if len(got) != 1 || !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%s: %v, %v", pat, got, err)
		}
		if f := ClosedFolders(err, ""); len(f) != 1 || f[0] != shut {
			t.Errorf("%s names %q, not the closed folder", pat, f)
		}
	}
	if got, err := l.Glob(root + "/open/*/a.conf"); len(got) != 1 || err != nil {
		t.Errorf("open folder: %v, %v", got, err)
	}
	if got, err := l.Glob(root + "/none/*"); len(got) != 0 || err != nil {
		t.Errorf("missing folder: %v, %v", got, err)
	}
	if l.CutSearches() != 0 {
		t.Error("a folder that may not be listed counts as a search that stopped early")
	}
}
