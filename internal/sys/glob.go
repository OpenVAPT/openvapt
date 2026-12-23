package sys

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Glob returns the same paths as filepath.Glob for an absolute pattern, at a
// cost that depends on the number of folders and not on the number of files.
// filepath.Glob lists every entry of every folder on the way, so a folder
// with very many files makes a scan slow and uses a lot of memory. Here a
// wildcard folder level keeps folders only, and a level with no wildcard is
// looked up directly instead of being listed. More than maxGlob matches at one
// level return ErrTooMany with the ones found so far.
func (l *Live) Glob(pattern string) ([]string, error) {
	if !strings.HasPrefix(pattern, "/") || strings.HasSuffix(pattern, "/") {
		return filepath.Glob(pattern)
	}
	if _, err := filepath.Match(pattern, ""); err != nil {
		return nil, err
	}
	paths := []string{"/"}
	var cut error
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
				}
				continue
			}
			names, err := l.names(dir, part, last)
			if err != nil {
				cut = err
			}
			for _, name := range names {
				next = append(next, strings.TrimSuffix(dir, "/")+"/"+name)
			}
		}
		paths = next
	}
	return paths, cut
}

// maxGlob bounds the paths one level of a pattern may hold in memory. Real
// servers stay far below it; a user who creates folders without end does not.
var maxGlob = 200000

// ErrTooMany says that a pattern matched more paths than one search keeps.
var ErrTooMany = errors.New("too many matching paths; the search stopped early")

// folderList is the remembered result of listing one folder.
type folderList struct {
	changed time.Time // modification time of the folder when it was listed
	names   []string
}

// names returns the sorted names in dir that match pattern. Unless files is
// set only folders, and links to folders, are returned. An unreadable folder
// has no names, as in filepath.Glob. A folder's subfolders are remembered
// until the folder changes.
func (l *Live) names(dir, pattern string, files bool) ([]string, error) {
	var out []string
	keep := func(name string) bool {
		if ok, _ := filepath.Match(pattern, name); ok {
			out = append(out, name)
		}
		return len(out) < maxGlob
	}
	if files {
		_, err := eachEntry(dir, func(e fs.DirEntry) bool { return keep(e.Name()) })
		sort.Strings(out)
		return out, tooMany(err)
	}
	if v, ok := l.folders.Load(dir); ok {
		if st, err := os.Stat(dir); err == nil && st.ModTime().Equal(v.(folderList).changed) {
			for _, name := range v.(folderList).names {
				keep(name)
			}
			return out, nil
		}
	}
	var sub []string
	changed, err := eachEntry(dir, func(e fs.DirEntry) bool {
		isDir := e.IsDir()
		if e.Type()&fs.ModeSymlink != 0 {
			st, err := os.Stat(filepath.Join(dir, e.Name()))
			isDir = err == nil && st.IsDir()
		}
		if isDir {
			sub = append(sub, e.Name())
		}
		return len(sub) < maxGlob
	})
	sort.Strings(sub)
	// Kernel and runtime folders change without a new modification time. What
	// is remembered for all folders together stays bounded.
	if err == nil && !volatile(dir) && l.remembered.Add(int64(len(sub)+1)) <= int64(maxGlob) {
		l.folders.Store(dir, folderList{changed, sub})
	}
	for _, name := range sub {
		keep(name)
	}
	return out, tooMany(err)
}

// tooMany keeps only the error that means a listing was cut short.
func tooMany(err error) error {
	if errors.Is(err, ErrTooMany) {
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
// the folder's modification time from before the listing.
func eachEntry(dir string, fn func(fs.DirEntry) bool) (time.Time, error) {
	f, err := openDir(dir)
	if err != nil {
		return time.Time{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return time.Time{}, err
	}
	for {
		entries, err := f.ReadDir(1024)
		for _, e := range entries {
			if !fn(e) {
				return st.ModTime(), ErrTooMany
			}
		}
		if errors.Is(err, io.EOF) {
			return st.ModTime(), nil
		}
		if err != nil {
			return st.ModTime(), err
		}
	}
}
