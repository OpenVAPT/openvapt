//go:build unix

package sys

import (
	"context"
	"os"
	"path/filepath"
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
