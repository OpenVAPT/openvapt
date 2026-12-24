package sys

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// A link into a folder that the user may not enter is not a broken link.
func TestLinkIntoAClosedFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may enter every folder")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	closed, links := filepath.Join(dir, "closed"), filepath.Join(dir, "links")
	for _, d := range []string{filepath.Join(closed, "home"), links} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{"bob": filepath.Join(closed, "home"), "broken": filepath.Join(dir, "none")} {
		if err := os.Symlink(target, filepath.Join(links, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) // #nosec G302 -- the test folder must be removable again
	l := NewLive()
	if st, err := l.Stat(filepath.Join(links, "bob")); err != nil || !st.Refused || st.Target != nil {
		t.Errorf("link into the closed folder: %+v %v", st, err)
	}
	if st, err := l.Stat(filepath.Join(links, "broken")); err != nil || st.Refused {
		t.Errorf("broken link: %+v %v", st, err)
	}
	if _, err := l.Glob(links + "/x*/key"); err != nil { // must not hide bob from the next search
		t.Errorf("Glob for another name: %v", err)
	}
	for range 2 { // the second answer must not come from what was remembered
		if _, err := l.Glob(links + "/b*/key"); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("Glob through the closed folder: %v", err)
		}
	}
	if _, err := l.Glob(links + "/br*/key"); err != nil {
		t.Errorf("Glob that does not meet it: %v", err)
	}
}
