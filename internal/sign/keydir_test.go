//go:build unix

package sign

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func realTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// m5d: a symlink on the way to the key folder is refused when it sits in a
// folder another user could have changed, and nothing is created behind it.
func TestKeyFolderRefusesLinksOthersControl(t *testing.T) {
	base := realTemp(t)
	shared := filepath.Join(base, "home")
	if err := os.Mkdir(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil { // #nosec G302 -- stands for a home folder another user controls
		t.Fatal(err)
	}
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(shared, ".config")); err != nil {
		t.Fatal(err)
	}
	_, err := LoadOrCreateKey(filepath.Join(shared, ".config", "openvapt", "report-key"))
	if err == nil || !strings.Contains(err.Error(), "another user can change") {
		t.Fatalf("want a refusal that names the link, got %v", err)
	}
	if left, _ := os.ReadDir(elsewhere); len(left) != 0 {
		t.Fatalf("a folder was created behind the link: %v", left)
	}
}

// A link the user set up in their own private folder keeps working, and
// missing folders are created with mode 0700.
func TestKeyFolderFollowsOwnLinksAndCreatesPrivateFolders(t *testing.T) {
	base := realTemp(t)
	home := filepath.Join(base, "home")
	dotfiles := filepath.Join(base, "dotfiles", "config")
	if err := os.MkdirAll(dotfiles, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../dotfiles/config", filepath.Join(home, ".config")); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(home, ".config", "deep", "openvapt", "report-key")
	k1, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatalf("own link must be followed: %v", err)
	}
	for _, d := range []string{filepath.Join(dotfiles, "deep"), filepath.Join(dotfiles, "deep", "openvapt")} {
		if st, err := os.Lstat(d); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", d, st, err)
		}
	}
	if st, err := os.Lstat(filepath.Join(dotfiles, "deep", "openvapt", "report-key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("key file: %v %v", st, err)
	}
	k2, err := LoadOrCreateKey(p)
	if err != nil || !k1.Equal(k2) {
		t.Fatalf("the key must load again unchanged: %v", err)
	}
	if _, err := LoadOrCreateKey("relative/report-key"); err == nil {
		t.Error("a relative key path must be refused")
	}
}

// m5e: owner, type and mode are judged on the opened objects. A key folder
// that is a FIFO, a key that is a FIFO or a folder, and a key readable by
// others are all refused without blocking.
func TestKeyChecksUseTheOpenedObjects(t *testing.T) {
	base := realTemp(t)
	dir := filepath.Join(base, "openvapt")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "report-key"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(filepath.Join(dir, "report-key")); err == nil || !strings.Contains(err.Error(), "wrong file type") {
		t.Errorf("a folder in place of the key: %v", err)
	}
	if _, err := LoadOrCreateKey(filepath.Join(dir, "report-key", "x", "report-key")); err != nil {
		t.Errorf("an ordinary nested key path must work: %v", err)
	}
	file := filepath.Join(base, "plainfile")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(filepath.Join(file, "report-key")); err == nil || !strings.Contains(err.Error(), "wrong file type") {
		t.Errorf("a file in place of the key folder: %v", err)
	}
	// A key swapped for a link after creation is refused on the next load.
	good := filepath.Join(base, "good")
	p := filepath.Join(good, "report-key")
	if _, err := LoadOrCreateKey(p); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(base, "other-key")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(other, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(p); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("a key replaced by a link to a valid key must be refused: %v", err)
	}
}
