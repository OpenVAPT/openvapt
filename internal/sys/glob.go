package sys

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Glob returns the same paths as filepath.Glob for an absolute pattern, at a
// cost that depends on the number of folders and not on the number of files.
// filepath.Glob lists every entry of every folder on the way, so a folder
// with very many files makes a scan slow and uses a lot of memory. Here a wildcard folder level keeps folders only, and a level with
// no wildcard is looked up directly instead of being listed.
func (l *Live) Glob(pattern string) ([]string, error) {
	if !strings.HasPrefix(pattern, "/") || strings.HasSuffix(pattern, "/") {
		return filepath.Glob(pattern)
	}
	if _, err := filepath.Match(pattern, ""); err != nil {
		return nil, err
	}
	paths := []string{"/"}
	parts := strings.FieldsFunc(pattern, func(r rune) bool { return r == '/' })
	for i, part := range parts {
		last := i == len(parts)-1
		var next []string
		for _, dir := range paths {
			if !strings.ContainsAny(part, `*?[\`) {
				p := strings.TrimSuffix(dir, "/") + "/" + part
				if _, err := os.Lstat(p); err == nil {
					next = append(next, p)
				}
				continue
			}
			for _, name := range l.names(dir, part, last) {
				next = append(next, strings.TrimSuffix(dir, "/")+"/"+name)
			}
		}
		paths = next
	}
	return paths, nil
}

// names returns the sorted names in dir that match pattern. Unless files is
// set only folders, and links to folders, are returned. An unreadable folder
// has no names, as in filepath.Glob.
func (l *Live) names(dir, pattern string, files bool) []string {
	var out []string
	keep := func(name string) {
		if ok, _ := filepath.Match(pattern, name); ok {
			out = append(out, name)
		}
	}
	if files {
		_ = eachEntry(dir, func(e fs.DirEntry) { keep(e.Name()) })
		sort.Strings(out)
		return out
	}
	v, ok := l.folders.Load(dir)
	if !ok {
		var sub []string
		err := eachEntry(dir, func(e fs.DirEntry) {
			isDir := e.IsDir()
			if e.Type()&fs.ModeSymlink != 0 {
				st, err := os.Stat(filepath.Join(dir, e.Name()))
				isDir = err == nil && st.IsDir()
			}
			if isDir {
				sub = append(sub, e.Name())
			}
		})
		sort.Strings(sub)
		v = sub
		// Kernel and runtime folders change while a scan runs.
		if err == nil && !volatile(dir) {
			l.folders.Store(dir, sub)
		}
	}
	for _, name := range v.([]string) {
		keep(name)
	}
	return out
}

func volatile(dir string) bool {
	for _, p := range []string{"/proc", "/sys", "/run", "/dev"} {
		if dir == p || strings.HasPrefix(dir, p+"/") {
			return true
		}
	}
	return false
}

// eachEntry calls fn for every entry of dir, reading a batch at a time so a
// very large folder is never held in memory.
func eachEntry(dir string, fn func(fs.DirEntry)) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() { // never open a pipe or a device
		return fs.ErrInvalid
	}
	f, err := os.Open(dir) // #nosec G304 -- listing a folder named by a check's fixed pattern
	if err != nil {
		return err
	}
	defer f.Close()
	for {
		entries, err := f.ReadDir(1024)
		for _, e := range entries {
			fn(e)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
