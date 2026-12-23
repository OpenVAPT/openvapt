package sys

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"testing"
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
