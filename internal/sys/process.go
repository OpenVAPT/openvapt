package sys

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// ErrOutside is returned by StatIn when a symbolic link leads out of the
// folder. The link is not followed.
var ErrOutside = errors.New("refused: a symbolic link leads out of the folder")

// procLinkRe matches the only links Readlink opens: the program a process
// runs and its open files.
var procLinkRe = regexp.MustCompile(`^/proc/([1-9][0-9]*)/(?:exe|fd/[0-9]+)$`)

// procLink checks path and returns the process number in it.
func procLink(path string) (string, error) {
	m := procLinkRe.FindStringSubmatch(path)
	if m == nil {
		return "", ErrNotAllowed
	}
	return m[1], nil
}

// Readlink returns the target text of a /proc/<pid>/exe or /proc/<pid>/fd
// link and never opens the target. This program itself is left out: its own
// links say nothing about the machine.
func (l *Live) Readlink(path string) (string, error) {
	pid, err := procLink(path)
	if err != nil {
		return "", err
	}
	if pid == fmt.Sprint(os.Getpid()) {
		return "", fs.ErrNotExist
	}
	target, err := os.Readlink(path)
	if errors.Is(err, syscall.ESRCH) { // the process ended
		err = fs.ErrNotExist
	}
	return target, err
}

// StatIn returns the metadata of the file rel in the folder root. Links are
// followed only while they stay inside root (see System).
func (l *Live) StatIn(root, rel string) (FileInfo, error) {
	// Opening a pipe would wait for ever, and opening a device can change it.
	if st, err := os.Stat(root); err != nil {
		return FileInfo{}, err
	} else if !st.IsDir() {
		return FileInfo{}, fs.ErrNotExist
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return FileInfo{}, err
	}
	defer func() { _ = r.Close() }()
	st, err := r.Stat(rel)
	switch {
	case err == nil:
		return toInfo(filepath.Join(root, rel), st), nil
	case errors.Is(err, syscall.ENOTDIR):
		return FileInfo{}, fs.ErrNotExist
	case strings.Contains(err.Error(), "path escapes from parent"): // os exports no name for it
		return FileInfo{}, ErrOutside
	}
	return FileInfo{}, err
}

func (r *Recorder) Readlink(p string) (string, error) {
	if _, err := procLink(p); err != nil {
		r.log("DENY", "link "+p)
		return "", err
	}
	r.log("link", p)
	return "", fs.ErrNotExist
}
func (r *Recorder) StatIn(root, rel string) (FileInfo, error) {
	return r.Stat(filepath.Join(root, rel))
}
func (r *Recorder) FileCaps(p string) ([]byte, error) {
	r.log("xattr", p+" (security.capability only)")
	return nil, nil
}

// Readlink returns the Links entry of path.
func (f *Fake) Readlink(p string) (string, error) {
	if _, err := procLink(p); err != nil {
		return "", err
	}
	if f.Denied[p] {
		return "", fs.ErrPermission
	}
	if t, ok := f.Links[p]; ok {
		return t, nil
	}
	return "", fs.ErrNotExist
}

// StatIn is Stat, except that a link out of root is refused as the live
// system refuses it. A folder needs an entry in Infos.
func (f *Fake) StatIn(root, rel string) (FileInfo, error) {
	if f.Denied[root] {
		return FileInfo{}, fs.ErrPermission
	}
	if i, ok := f.Infos[root]; !ok || !i.IsDir {
		return FileInfo{}, fs.ErrNotExist
	}
	p := root
	for _, part := range strings.Split(rel, "/") {
		p += "/" + part
		if f.Denied[p] {
			return FileInfo{}, fs.ErrPermission
		}
		if i := f.Infos[p]; i.Mode&fs.ModeSymlink != 0 {
			if i.Target == nil {
				return FileInfo{}, fs.ErrNotExist
			}
			if p = i.Target.Path; !strings.HasPrefix(p, root+"/") {
				return FileInfo{}, ErrOutside
			}
		}
	}
	return f.Stat(p)
}

// FileCaps returns the Caps entry of path.
func (f *Fake) FileCaps(p string) ([]byte, error) {
	if f.Denied[p] {
		return nil, fs.ErrPermission
	}
	return f.Caps[p], nil
}
