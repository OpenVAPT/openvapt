package check

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/openvapt/openvapt/internal/sys"
)

// Watched is a System that notes each path the user running the scan may not
// open, so that a check does not say Pass without having seen it. Register
// wraps every check in one. Shared readers that keep an answer for the whole
// scan work on sys.Base and report what they could not read themselves, and a
// check to which an unread path does not matter reads it through sys.Base too.
type Watched struct {
	sys.System
	mu     sync.Mutex
	seen   map[string]bool
	unread []string
	folder map[string]bool // those that a search met, not a file the check opens
}

// Watch returns s with an empty list of unread paths. Make one for each run.
func Watch(s sys.System) *Watched {
	return &Watched{System: s, seen: map[string]bool{}, folder: map[string]bool{}}
}

// Unread returns the paths noted so far, in the order they were tried.
func (w *Watched) Unread() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.unread)
}

// careful wraps the Run function of a check (see Watched).
func careful(run func(context.Context, sys.System) []Result) func(context.Context, sys.System) []Result {
	return func(ctx context.Context, s sys.System) []Result {
		w := Watch(s)
		return w.judge(run(ctx, w))
	}
}

const (
	// mayNotOpen is the message for unread paths.
	mayNotOpen = "The user running the scan may not open every file or folder this check looks at, so the result is not confirmed. Run the scan as root for a full answer. A network or FUSE folder can stay closed even to root"
	// notOpened starts the evidence line of a Fail that did not see everything.
	notOpened = "Not opened, because the user running the scan may not: "
	// notSeen follows the reason of a Skip that rests on a closed folder.
	notSeen = " (or not visible without root)"
)

// judge adds the unread paths to the results of a check. A single Pass, or
// a setting that was not found, becomes Incomplete. Any other Fail stands and
// names the paths. Among results for several targets, the paths
// that no Incomplete names yet are one more result. A Skip becomes Incomplete
// when an unread path does exist, and otherwise says that not all was visible.
func (w *Watched) judge(rs []Result) []Result {
	paths := w.Unread()
	if len(paths) == 0 || len(rs) == 0 {
		return rs
	}
	if len(rs) == 1 {
		r := rs[0]
		switch {
		case r.Status == Pass || r.missing:
			return []Result{IncompleteR(r.Target, mayNotOpen, append(few(paths), r.Evidence...)...)}
		case r.Status == Fail:
			r.Evidence = append(slices.Clone(r.Evidence), notOpened+strings.Join(few(paths), ", "))
			return []Result{r}
		case r.Status != Skip:
			return rs
		case slices.ContainsFunc(paths, func(p string) bool { _, err := w.System.Stat(p); return err == nil && !w.folder[p] }):
			return []Result{IncompleteR(r.Target, mayNotOpen, few(paths)...)}
		case !strings.Contains(r.Message, "root)"):
			r.Message += notSeen
		}
		return []Result{r}
	}
	paths = slices.DeleteFunc(paths, func(p string) bool {
		return slices.ContainsFunc(rs, func(r Result) bool {
			return r.Status == Incomplete && (r.Target == p || slices.Contains(r.Evidence, p))
		})
	})
	if len(paths) == 0 {
		return rs
	}
	return append(slices.Clone(rs), IncompleteR("files", mayNotOpen, few(paths)...))
}

// few shortens a long list of paths for a report.
func few(paths []string) []string {
	if len(paths) > 20 {
		return append(slices.Clone(paths[:20]), "and more")
	}
	return paths
}

// Unwrap returns the System below, which is the one that caches belong to.
func (w *Watched) Unwrap() sys.System { return w.System }

func (w *Watched) note(path string, err error) {
	if !errors.Is(err, fs.ErrPermission) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.seen[path] {
		w.seen[path] = true
		w.unread = append(w.unread, path)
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
	if st.Refused {
		w.note(path, fs.ErrPermission)
	}
	return st, err
}

func (w *Watched) Glob(pattern string) ([]string, error) {
	m, err := w.System.Glob(pattern)
	if errors.Is(err, fs.ErrPermission) {
		for _, p := range sys.ClosedFolders(err, pattern) {
			w.mu.Lock()
			w.folder[p] = w.folder[p] || !w.seen[p]
			w.mu.Unlock()
			w.note(p, err)
		}
	}
	return m, err
}

func (w *Watched) StatIn(root, rel string) (sys.FileInfo, error) {
	st, err := w.System.StatIn(root, rel)
	w.note(path.Join(root, rel), err)
	return st, err
}

func (w *Watched) FileCaps(path string) ([]byte, error) {
	b, err := w.System.FileCaps(path)
	w.note(path, err)
	return b, err
}
