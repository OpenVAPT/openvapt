package check

import (
	"context"
	"errors"
	"io/fs"
	"slices"

	"github.com/openvapt/openvapt/internal/sys"
)

// Watched is a System that notes each path the user running the scan may not
// open, so that a check does not say Pass without having seen it.
type Watched struct {
	sys.System
	Unread []string
}

// Watch returns s with an empty list of unread paths. Make one for each run.
func Watch(s sys.System) *Watched { return &Watched{System: s} }

// Careful wraps the Run function of a check whose paths all matter to it.
func Careful(run func(context.Context, sys.System) []Result) func(context.Context, sys.System) []Result {
	return func(ctx context.Context, s sys.System) []Result {
		w := Watch(s)
		return w.Judge(run(ctx, w))
	}
}

// mayNotOpen is the message for the paths in Watched.Unread.
const mayNotOpen = "The user running the scan may not open every file or folder this check looks at, so the result is not confirmed. Run the scan as root for a full answer"

// Judge adds the unread paths to the results of a check. A single Pass becomes
// Incomplete and a Fail stands. Among results for several targets, the unread
// paths are one more result. A Skip stays unless an unread path does exist.
func (w *Watched) Judge(rs []Result) []Result {
	if len(w.Unread) == 0 {
		return rs
	}
	paths := w.Unread
	if len(paths) > 20 {
		paths = append(slices.Clone(paths[:20]), "and more")
	}
	if len(rs) == 1 {
		switch {
		case rs[0].Status == Pass:
			return []Result{IncompleteR(rs[0].Target, mayNotOpen, append(slices.Clone(paths), rs[0].Evidence...)...)}
		case rs[0].Status != Skip:
			return rs
		case !slices.ContainsFunc(w.Unread, func(p string) bool { _, err := w.System.Stat(p); return err == nil }):
			return rs
		}
		return []Result{IncompleteR(rs[0].Target, mayNotOpen, paths...)}
	}
	return append(slices.Clone(rs), IncompleteR("files", mayNotOpen, paths...))
}

// Unwrap returns the System below, which is the one that caches belong to.
func (w *Watched) Unwrap() sys.System { return w.System }

func (w *Watched) note(path string, err error) {
	if errors.Is(err, fs.ErrPermission) && !slices.Contains(w.Unread, path) {
		w.Unread = append(w.Unread, path)
	}
}

func (w *Watched) ReadFile(ctx context.Context, path string) (sys.ReadResult, error) {
	r, err := w.System.ReadFile(ctx, path)
	w.note(path, err)
	return r, err
}

func (w *Watched) ReadFileNoFollow(ctx context.Context, path string) (sys.ReadResult, error) {
	r, err := sys.ReadFileNoFollow(ctx, w.System, path)
	w.note(path, err)
	return r, err
}

func (w *Watched) Stat(path string) (sys.FileInfo, error) {
	st, err := w.System.Stat(path)
	w.note(path, err)
	return st, err
}

func (w *Watched) Glob(pattern string) ([]string, error) {
	m, err := w.System.Glob(pattern)
	w.note(pattern, err)
	return m, err
}
