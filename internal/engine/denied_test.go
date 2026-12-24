package engine

import (
	"context"
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/lab"
	"github.com/openvapt/openvapt/internal/sys"
)

// denying is a system on which the user running the scan may not open one file
// or folder, as in a scan without root.
type denying struct {
	*sys.Fake
	file   string // may not be read
	folder string // may not be listed or entered
}

func (d *denying) under(p string) bool {
	return d.folder != "" && strings.HasPrefix(p, d.folder+"/")
}

func (d *denying) ReadFile(ctx context.Context, p string) (sys.ReadResult, error) {
	if p == d.file || d.under(p) {
		return sys.ReadResult{}, fs.ErrPermission
	}
	return d.Fake.ReadFile(ctx, p)
}

func (d *denying) ReadFileNoFollow(ctx context.Context, p string) (sys.ReadResult, error) {
	if p == d.file || d.under(p) {
		return sys.ReadResult{}, fs.ErrPermission
	}
	return d.Fake.ReadFileNoFollow(ctx, p)
}

func (d *denying) Stat(p string) (sys.FileInfo, error) {
	if d.under(p) {
		return sys.FileInfo{}, fs.ErrPermission
	}
	st, err := d.Fake.Stat(p)
	if err != nil && p == d.folder { // a folder the lab knows only by the files in it
		return sys.FileInfo{Path: p, IsDir: true, Mode: fs.ModeDir | 0o700}, nil
	}
	return st, err
}

func (d *denying) Glob(pattern string) ([]string, error) {
	all, err := d.Fake.Glob(pattern)
	var out []string
	for _, p := range all {
		if !d.under(p) {
			out = append(out, p)
		}
	}
	if len(out) < len(all) {
		err = fs.ErrPermission
	}
	return out, err
}

func (d *denying) Walk(ctx context.Context, root string, n int) (sys.WalkResult, error) {
	return d.WalkPrune(ctx, root, n, nil)
}

func (d *denying) WalkPrune(ctx context.Context, root string, n int, prune []string) (sys.WalkResult, error) {
	w, err := d.Fake.WalkPrune(ctx, root, n, prune)
	var files []sys.FileInfo
	for _, f := range w.Files {
		if !d.under(f.Path) {
			files = append(files, f)
		}
	}
	if len(files) < len(w.Files) {
		w.Files, w.Complete = files, false
	}
	return w, err
}

// A file or folder that the scan may not open never turns a finding into a
// Pass: the check says Incomplete, or Skipped when it saw nothing at all.
func TestDeniedPathNeverPasses(t *testing.T) {
	base := lab.Vulnerable()
	fails := map[string]bool{}
	for _, c := range check.All() {
		for _, r := range c.Run(t.Context(), base) {
			fails[c.ID] = fails[c.ID] || r.Status == check.Fail
		}
	}
	paths := map[string]bool{} // path -> is a folder
	for p := range base.Files {
		if strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") || !strings.HasPrefix(p, "/") {
			continue
		}
		paths[p] = false
		paths[path.Dir(p)] = true
	}
	for p := range base.Infos {
		if d := path.Dir(p); d != "/" && !strings.HasPrefix(p, "/proc/") && !strings.HasPrefix(p, "/sys/") {
			paths[d] = true
		}
	}
	var names []string
	for p := range paths {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		d := &denying{Fake: base, file: p}
		if paths[p] {
			d = &denying{Fake: base, folder: p}
		}
		for _, c := range check.All() {
			if !fails[c.ID] {
				continue
			}
			passed, other := false, false
			for _, r := range c.Run(t.Context(), d) {
				passed = passed || r.Status == check.Pass
				other = other || r.Status != check.Pass && r.Status != check.Skip
			}
			if passed && !other {
				t.Errorf("%s passes when %s may not be opened", c.ID, p)
			}
		}
	}
}
