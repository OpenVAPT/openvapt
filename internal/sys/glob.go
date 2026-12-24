package sys

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Glob returns the same paths as filepath.Glob for an absolute pattern, at a
// cost that depends on the number of folders and not on the number of files.
// filepath.Glob lists every entry of every folder on the way, so a folder
// with very many files makes a scan slow and uses a lot of memory. Here a
// wildcard folder level keeps folders only, and a level with no wildcard is
// looked up directly instead of being listed. More than maxGlob matches at one
// level return ErrTooMany with the ones found so far. A folder that the user
// running the scan may not list gives a ClosedError, which is an
// fs.ErrPermission, with what was found elsewhere.
func (l *Live) Glob(pattern string) ([]string, error) {
	if !strings.HasPrefix(pattern, "/") || strings.HasSuffix(pattern, "/") {
		return filepath.Glob(pattern)
	}
	if _, err := filepath.Match(pattern, ""); err != nil {
		return nil, err
	}
	paths := []string{"/"}
	var cut error
	var closed []string
	parts := strings.FieldsFunc(pattern, func(r rune) bool { return r == '/' })
	for i, part := range parts {
		last := i == len(parts)-1
		var next []string
		for _, dir := range paths {
			if len(next) >= maxGlob {
				cut = ErrTooMany
				break
			}
			if !strings.ContainsAny(part, `*?[\`) {
				p := strings.TrimSuffix(dir, "/") + "/" + part
				if _, err := os.Lstat(p); err == nil {
					next = append(next, p)
				} else if errors.Is(err, fs.ErrPermission) {
					closed = append(closed, dir)
				}
				continue
			}
			names, err := l.names(dir, part, last, maxGlob-len(next))
			if errors.Is(err, fs.ErrPermission) {
				closed = append(closed, ClosedFolders(err, dir)...)
			} else if err != nil {
				cut = err
			}
			for _, name := range names {
				next = append(next, strings.TrimSuffix(dir, "/")+"/"+name)
			}
		}
		paths = next
	}
	if cut != nil {
		l.cut.Add(1)
		return paths, cut
	}
	if len(closed) > 0 {
		sort.Strings(closed)
		return paths, &ClosedError{slices.Compact(closed)}
	}
	return paths, nil
}

// ClosedError says that a search met folders which may not be opened.
type ClosedError struct{ Folders []string }

func (e *ClosedError) Error() string {
	return "permission denied: " + strings.Join(e.Folders, ", ")
}

// Unwrap makes errors.Is(err, fs.ErrPermission) true.
func (e *ClosedError) Unwrap() error { return fs.ErrPermission }

// ClosedFolders returns the folders that a refused search names, or other
// when it names none.
func ClosedFolders(err error, other string) []string {
	var c *ClosedError
	if errors.As(err, &c) {
		return c.Folders
	}
	return []string{other}
}

// CutSearches counts the searches that stopped early, so that a scan can say
// which checks may have missed files.
func (l *Live) CutSearches() int64 { return l.cut.Load() }

// maxGlob bounds the paths one level of a pattern may hold in memory. Real
// servers stay far below it; a user who creates folders without end does not.
var maxGlob = 200000

// ErrTooMany says that a pattern matched more paths than one search keeps.
var ErrTooMany = errors.New("too many matching paths; the search stopped early")

// folderList is the remembered result of listing one folder.
type folderList struct {
	folder fs.FileInfo // the folder as it was when it was listed
	names  []string
}

// current reports whether dir is still the folder that was listed, unchanged.
// The path can lead to another folder with the same modification time.
func (f folderList) current(dir string) bool {
	st, err := os.Stat(dir)
	return err == nil && os.SameFile(st, f.folder) && st.ModTime().Equal(f.folder.ModTime())
}

// names returns the sorted names in dir that match pattern, at most limit. Unless files is
// set only folders, and links to folders, are returned. A folder's subfolders are remembered
// until the folder changes.
func (l *Live) names(dir, pattern string, files bool, limit int) ([]string, error) {
	var out []string
	keep := func(name string) bool {
		if ok, _ := filepath.Match(pattern, name); !ok {
			return true
		}
		if len(out) >= limit {
			return false
		}
		out = append(out, name)
		return true
	}
	keepAll := func(names []string) error {
		for _, name := range names {
			if !keep(name) {
				return ErrTooMany
			}
		}
		return nil
	}
	if files {
		_, err := eachEntry(dir, func(e fs.DirEntry) bool { return keep(e.Name()) })
		sort.Strings(out)
		return out, reported(err)
	}
	if v, ok := l.folders.Load(dir); ok {
		if f := v.(folderList); f.current(dir) {
			err := keepAll(f.names)
			return out, err
		}
	}
	var sub []string
	// A link whose target may not be looked at could be a folder. The listing is
	// not remembered then, because a search for another name must say so too.
	var refused []string
	unsure := false
	folder, err := eachEntry(dir, func(e fs.DirEntry) bool {
		isDir := e.IsDir()
		if e.Type()&fs.ModeSymlink != 0 {
			st, err := os.Stat(filepath.Join(dir, e.Name()))
			isDir = err == nil && st.IsDir()
			closed := errors.Is(err, fs.ErrPermission)
			unsure = unsure || closed
			if ok, _ := filepath.Match(pattern, e.Name()); ok && closed {
				if len(refused) >= maxGlob {
					return false
				}
				refused = append(refused, strings.TrimSuffix(dir, "/")+"/"+e.Name())
			}
		}
		if isDir && len(sub) >= maxGlob {
			return false
		}
		if isDir {
			sub = append(sub, e.Name())
		}
		return true
	})
	sort.Strings(sub)
	// Kernel and runtime folders change without a new modification time. What
	// is remembered for all folders together stays bounded.
	if err == nil && !unsure && !volatile(dir) && l.remembered.Add(int64(len(sub)+1)) <= int64(maxGlob) {
		l.folders.Store(dir, folderList{folder, sub})
	}
	if e := keepAll(sub); e != nil {
		return out, e
	}
	if err == nil && len(refused) > 0 {
		err = &ClosedError{refused}
	}
	return out, reported(err)
}

// reported keeps only the errors that mean a listing lacks something: it was
// cut short, or not allowed.
func reported(err error) error {
	if errors.Is(err, ErrTooMany) || errors.Is(err, fs.ErrPermission) {
		return err
	}
	return nil
}

func volatile(dir string) bool {
	for _, p := range []string{"/proc", "/sys", "/run", "/dev"} {
		if dir == p || strings.HasPrefix(dir, p+"/") {
			return true
		}
	}
	return false
}

// eachEntry calls fn for every entry of dir until fn returns false, reading a
// batch at a time so a very large folder is never held in memory. It returns
// the folder as it was before the listing.
func eachEntry(dir string, fn func(fs.DirEntry) bool) (fs.FileInfo, error) {
	f, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	for {
		entries, err := f.ReadDir(1024)
		for _, e := range entries {
			if !fn(e) {
				return st, ErrTooMany
			}
		}
		if errors.Is(err, io.EOF) {
			return st, nil
		}
		if err != nil {
			return st, err
		}
	}
}
