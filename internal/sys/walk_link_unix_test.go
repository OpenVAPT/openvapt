//go:build unix

package sys

import (
	"context"
	"os"
	"path/filepath"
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
