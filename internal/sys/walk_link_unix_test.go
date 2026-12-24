//go:build unix

package sys

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWalkSaysWhenItsRootIsALink(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "l")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	l := NewLive()
	if w, err := l.Walk(context.Background(), link, 10); err != nil || !w.Linked || len(w.Files) != 0 {
		t.Errorf("linked root: %+v %v", w, err)
	}
	if w, err := l.Walk(context.Background(), dir, 10); err != nil || w.Linked || len(w.Files) != 1 {
		t.Errorf("real root: %+v %v", w, err)
	}
	// A folder that may be listed but not entered is unread, not a link.
	if err := os.Chmod(dir, 0o400); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }() // #nosec G302 -- a folder, for the clean-up
	if w, err := l.Walk(context.Background(), dir, 10); os.Geteuid() != 0 && (err != nil || w.Linked || w.Complete) {
		t.Errorf("locked root: %+v %v", w, err)
	}
}

// A folder swapped for a pipe must not hold up the scan.
func TestGlobDoesNotBlockOnAPipe(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "p"), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if m, _ := NewLive().Glob(root + "/p/*"); len(m) != 0 {
			t.Errorf("got %v", m)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the search is blocked on a pipe")
	}
}

// hooked runs fn once, the first time the walk looks at its context.
type hooked struct {
	context.Context
	fn func()
}

func (h *hooked) Err() error {
	if h.fn != nil {
		f := h.fn
		h.fn = nil
		f()
	}
	return h.Context.Err()
}

// A root swapped for a link during the walk must not lead into the linked
// folder, even when it is swapped back later.
func TestWalkStaysInTheFolderItOpened(t *testing.T) {
	top := t.TempDir()
	root, secret := filepath.Join(top, "web"), filepath.Join(top, "secret")
	for _, p := range []string{filepath.Join(root, "a", "mine"), filepath.Join(secret, "a", "theirs")} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := &hooked{Context: context.Background(), fn: func() {
		if err := os.Rename(root, root+".away"); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(secret, root); err != nil {
			t.Error(err)
		}
	}}
	w, err := NewLive().Walk(ctx, root, 100)
	if err != nil || len(w.Files) != 1 || w.Files[0].Path != filepath.Join(root, "a", "mine") {
		t.Errorf("got %+v %v", w, err)
	}
}

func TestWalkListsPrunesAndStops(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"b", "a/2", "a/1", "skip/x", "a/deep/z"} {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(root, filepath.Join(root, "a", "loop")); err != nil {
		t.Fatal(err)
	}
	l, ctx := NewLive(), context.Background()
	w, err := l.WalkPrune(ctx, root, 100, []string{root + "/skip"})
	var got []string
	for _, f := range w.Files {
		got = append(got, strings.TrimPrefix(f.Path, root))
	}
	if err != nil || !w.Complete || strings.Join(got, " ") != "/a/1 /a/2 /a/deep/z /b" || w.Files[0].Size != 1 {
		t.Errorf("got %v %+v %v", got, w, err)
	}
	if w, _ := l.Walk(ctx, root, 2); w.Complete || len(w.Files) != 2 {
		t.Errorf("cap: %+v", w)
	}
	if w, err := l.Walk(ctx, root+"/none", 9); w.Complete || err != nil {
		t.Errorf("missing root: %+v %v", w, err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.Walk(stopped, root, 9); err == nil {
		t.Error("a stopped walk must say so")
	}
}

// The order and the content are those of filepath.WalkDir, so a limit keeps
// the same files.
func TestWalkMatchesStandardLibrary(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"z", "a/.env", "a-b/f", "a/b/c/1", "a.txt", "b/x", "b/y/z", strings.Repeat("d/", 30) + "deep", strings.Repeat("d/", 77) + "deeper"} {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var want []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			want = append(want, p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= len(want)+1; n++ {
		w, err := NewLive().Walk(context.Background(), root, n)
		var got []string
		for _, f := range w.Files {
			got = append(got, f.Path)
		}
		if exp := want[:min(n, len(want))]; err != nil || !slices.Equal(got, exp) || w.Complete != (n > len(want)) {
			t.Errorf("limit %d: got %v complete %v, want %v", n, got, w.Complete, exp)
		}
	}
}

// atCall runs fn at the n-th time the walk looks at its context.
type atCall struct {
	context.Context
	n, calls int
	fn       func()
}

func (c *atCall) Err() error {
	if c.calls++; c.calls == c.n {
		c.fn()
	}
	return c.Context.Err()
}

// A folder inside the root that is swapped for a link to its neighbour is
// never read under the wrong name, whenever the swap happens, and is said
// when it was already listed.
func TestWalkLeavesOutASwappedFolder(t *testing.T) {
	for _, deep := range []string{"", strings.Repeat("d/", 26)} {
		said := false
		for n, last := 1, 1; n <= last; n++ {
			at := filepath.Join(t.TempDir(), deep)
			for _, p := range []string{"a/first", "b/mine", "c/other"} {
				p = filepath.Join(at, p)
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			b := filepath.Join(at, "b")
			ctx := &atCall{Context: context.Background(), n: n, fn: func() {
				if err := errors.Join(os.Rename(b, b+".away"), os.Symlink("c", b)); err != nil {
					t.Error(err)
				}
			}}
			w, err := NewLive().Walk(ctx, strings.TrimSuffix(at, strings.TrimSuffix("/"+deep, "/")), 100)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range w.Files {
				if f.Path == filepath.Join(b, "other") {
					t.Errorf("swap at call %d: read through the link", n)
				}
			}
			said = said || !w.Complete
			last = ctx.calls
		}
		if !said {
			t.Error("no walk said that a listed folder was swapped")
		}
	}
}

// A folder with more entries than one walk holds is cut and said.
func TestWalkBoundsWhatItHolds(t *testing.T) {
	limit := maxHeld
	maxHeld = 3
	defer func() { maxHeld = limit }()
	root := t.TempDir()
	for _, d := range []string{"a", "b", "c", "d", "e"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if w, err := NewLive().Walk(context.Background(), root, 10); err != nil || w.Complete {
		t.Errorf("got %+v %v", w, err)
	}
}

// Folders inside folders can be deeper than any path the kernel takes.
func TestWalkStopsAtTheLongestPath(t *testing.T) {
	root := t.TempDir()
	at, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.Repeat("d", 200)
	for range 25 {
		if err := at.Mkdir(name, 0o750); err != nil {
			t.Fatal(err)
		}
		next, err := at.OpenRoot(name)
		if err != nil {
			t.Fatal(err)
		}
		_ = at.Close()
		at = next
	}
	if f, err := at.Create("deep"); err != nil {
		t.Fatal(err)
	} else {
		_ = f.Close()
	}
	_ = at.Close()
	if w, err := NewLive().Walk(context.Background(), root, 10); err != nil || w.Complete || len(w.Files) != 0 {
		t.Errorf("got %+v %v", w, err)
	}
}
