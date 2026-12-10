package sys

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
)

// Coordinator item 0: the Fake and the Recorder cope with symlink entries
// that carry a Target, the way Live.Stat reports them.
func TestFakeAndRecorderSymlinks(t *testing.T) {
	ctx := context.Background()
	target := FileInfo{Path: "/usr/lib/systemd/system/app.service", Mode: 0o644}
	f := &Fake{
		Files: map[string]string{target.Path: "[Service]\n"},
		Infos: map[string]FileInfo{
			"/etc/systemd/system/app.service":  {Path: "/etc/systemd/system/app.service", Mode: fs.ModeSymlink | 0o777, Target: &target},
			"/etc/systemd/system/gone.service": {Path: "/etc/systemd/system/gone.service", Mode: fs.ModeSymlink | 0o777},
			"/etc/systemd/system/plain.conf":   {Path: "/etc/systemd/system/plain.conf", Mode: 0o600},
		},
	}
	fi, err := f.Stat("/etc/systemd/system/app.service")
	if err != nil || fi.Mode&fs.ModeSymlink == 0 || fi.Target == nil {
		t.Fatalf("Stat: %+v %v", fi, err)
	}
	if eff, ok := fi.Effective(); !ok || eff.Path != target.Path || eff.Mode.Perm() != 0o644 {
		t.Errorf("Effective = %+v %v", eff, ok)
	}
	if r, err := f.ReadFile(ctx, "/etc/systemd/system/app.service"); err != nil || string(r.Data) != "[Service]\n" {
		t.Errorf("ReadFile must follow the link: %q %v", r.Data, err)
	}
	if _, err := ReadFileNoFollow(ctx, f, "/etc/systemd/system/app.service"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("no-follow read of a link: %v", err)
	}
	if _, err := f.ReadFile(ctx, "/etc/systemd/system/gone.service"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("broken link: %v", err)
	}
	fi, _ = f.Stat("/etc/systemd/system/gone.service")
	if _, ok := fi.Effective(); ok {
		t.Error("a broken link has nothing to judge")
	}
	w, _ := f.Walk(ctx, "/etc/systemd/system", 10)
	if len(w.Files) != 1 || w.Files[0].Path != "/etc/systemd/system/plain.conf" {
		t.Errorf("Walk must list regular entries only, got %+v", w.Files)
	}

	var b strings.Builder
	rec := &Recorder{W: &b}
	if fi, err := rec.Stat("/etc/systemd/system/app.service"); !errors.Is(err, fs.ErrNotExist) || fi.Target != nil {
		t.Errorf("Recorder.Stat: %+v %v", fi, err)
	}
	if eff, ok := (FileInfo{}).Effective(); !ok || eff.Target != nil {
		t.Error("the zero FileInfo is its own effective metadata")
	}
	if !strings.Contains(b.String(), "stat   /etc/systemd/system/app.service") {
		t.Errorf("recorder output: %q", b.String())
	}
}
