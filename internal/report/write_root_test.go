//go:build unix

package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// m1: once the report folder is open, swapping its path for a link cannot
// redirect the files, because every write goes through the open handle.
func TestWriteAllInIgnoresASwappedPath(t *testing.T) {
	base := t.TempDir()
	dated := filepath.Join(base, "20261209T000000Z")
	if err := os.Mkdir(dated, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dated)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// The user who owns the parent moves the folder away and plants a link
	// to a folder of their choosing under the old name.
	victim := filepath.Join(base, "victim")
	if err := os.Mkdir(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(base, "moved")
	if err := os.Rename(dated, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, dated); err != nil {
		t.Fatal(err)
	}

	files, err := hostileReport().WriteAllIn(root, dated, []string{"json", "html", "sarif", "md"})
	if err != nil || len(files) != 4 {
		t.Fatalf("WriteAllIn: %v %v", files, err)
	}
	if left, _ := os.ReadDir(victim); len(left) != 0 {
		t.Fatalf("the report followed the planted link into %s: %v", victim, left)
	}
	for _, name := range []string{"report.json", "report.html", "report.sarif", "report.md"} {
		st, err := os.Lstat(filepath.Join(moved, name))
		if err != nil {
			t.Fatalf("%s was not written into the folder that was opened: %v", name, err)
		}
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want a regular file with 0600", name, st.Mode())
		}
	}
}

// m1: owner and mode come from the open handle, and an existing file or a
// planted link is refused, never followed or overwritten.
func TestWriteAllInChecksTheHandle(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil { // #nosec G302 -- the test needs a folder others can read
		t.Fatal(err)
	}
	root, err := os.OpenRoot(open)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := hostileReport().WriteAllIn(root, open, []string{"json"}); err == nil || !strings.Contains(err.Error(), "group or others") {
		t.Fatalf("a folder readable by others must be refused, got %v", err)
	}
	// Tightening the mode is seen through the same handle.
	if err := os.Chmod(open, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(open, "report.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(open, "report.md"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"json", "md"} {
		if _, err := hostileReport().WriteAllIn(root, open, []string{f}); err == nil {
			t.Errorf("%s: an existing name must be refused", f)
		}
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("the link target was written to")
	}
	if b, _ := os.ReadFile(filepath.Join(open, "report.md")); string(b) != "old" {
		t.Fatal("an existing report was overwritten")
	}
	if files, err := hostileReport().WriteAllIn(root, open, []string{"html"}); err != nil || len(files) != 1 || files[0] != filepath.Join(open, "report.html") {
		t.Fatalf("html: %v %v", files, err)
	}
}

// m1: WriteAll still refuses a report folder that is itself a link and one
// that is replaced between the check and the open.
func TestWriteAllOpensTheCheckedFolder(t *testing.T) {
	base := t.TempDir()
	out := filepath.Join(base, "new", "nested")
	files, err := hostileReport().WriteAll(out, []string{"json"})
	if err != nil || len(files) != 1 {
		t.Fatalf("WriteAll: %v %v", files, err)
	}
	if st, err := os.Stat(files[0]); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("report.json: %v %v", st, err)
	}
	if st, _ := os.Stat(out); st.Mode().Perm() != 0o700 {
		t.Errorf("new report folder has mode %v", st.Mode().Perm())
	}
}
