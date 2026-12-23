//go:build unix

package sys

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openRead opens path read-only without ever blocking (O_NONBLOCK keeps a
// FIFO or device from stalling the scan) and, when noFollow is set, refuses
// a symlink in the final path component (O_NOFOLLOW).
func openRead(path string, noFollow bool) (*os.File, error) {
	flags := syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if noFollow {
		flags |= syscall.O_NOFOLLOW
	}
	return os.OpenFile(path, flags, 0)
}

// openDir opens a folder for listing. The kernel refuses anything that is not
// a folder, so a path swapped for a pipe or a device never blocks the scan.
func openDir(path string) (*os.File, error) {
	return os.OpenFile(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) // #nosec G304 -- a folder named by a check's fixed pattern
}

// openDirIn is openDir for a folder beneath r.
func openDirIn(r *os.Root, rel string) (*os.File, error) {
	return r.OpenFile(rel, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
}

// trustedDir reports whether only root can create, rename or replace entries
// in a folder: it is owned by root and not writable by group or others.
func trustedDir(st fs.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Uid == 0 && st.Mode().Perm()&0o022 == 0
}

// maxLinkHops bounds symlink resolution in root-only folders.
const maxLinkHops = 40

// untrustedAnchor walks an absolute, cleaned path from / and returns the
// first folder on it that a non-root user can write, together with the
// path components beneath it. Links met before that point live in folders
// only root can write, so root put them there (/var/www on a separate disk,
// /home linked elsewhere) and they are followed. anchor is "" when every
// folder on the path is root-only; resolved is then the real path.
func untrustedAnchor(path string) (anchor string, rest []string, resolved string, err error) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	cur := "/"
	hops := 0
	for i := 0; i < len(parts); i++ {
		st, err := os.Stat(cur)
		if err != nil {
			return "", nil, "", err
		}
		if !trustedDir(st) {
			return cur, parts[i:], "", nil
		}
		next := filepath.Join(cur, parts[i])
		if i == len(parts)-1 {
			return "", nil, next, nil
		}
		lst, err := os.Lstat(next)
		if err != nil {
			return "", nil, "", err
		}
		if lst.Mode()&fs.ModeSymlink != 0 {
			if hops++; hops > maxLinkHops {
				return "", nil, "", ErrNotRegular
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", nil, "", err
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(cur, target)
			}
			full := filepath.Clean(target + "/" + strings.Join(parts[i+1:], "/"))
			parts = strings.Split(strings.TrimPrefix(full, "/"), "/")
			cur, i = "/", -1
			continue
		}
		if !lst.IsDir() {
			return "", nil, "", syscall.ENOTDIR
		}
		cur = next
	}
	return "", nil, cur, nil
}

// openNoSymlinks opens a regular file for reading and refuses a symlink in
// the final component and in every component beneath the first folder a
// non-root user can write. Under a web document root owned by the site user
// that means no link anywhere beneath the root is followed, so a linked
// parent folder cannot lead a root scan to /etc/shadow.
//
// Beneath the anchor every step goes through an os.Root (openat on the open
// folder, never a path string), each entry is checked with Lstat before it
// is opened, and the opened object is compared with the checked one, so
// swapping an entry between the check and the open is refused as well. A
// FIFO, socket or device is refused before it is opened.
func openNoSymlinks(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, ErrNotRegular
	}
	anchor, rest, resolved, err := untrustedAnchor(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	if anchor == "" {
		lst, err := os.Lstat(resolved)
		if err != nil {
			return nil, err
		}
		if !lst.Mode().IsRegular() {
			return nil, ErrNotRegular
		}
		f, err := openRead(resolved, true)
		if err != nil {
			return nil, err
		}
		return sameOrClose(f, lst)
	}
	root, err := os.OpenRoot(anchor)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	for _, name := range rest[:len(rest)-1] {
		lst, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		if !lst.IsDir() {
			return nil, ErrNotRegular // a symlink, or not a folder at all
		}
		next, err := root.OpenRoot(name)
		if err != nil {
			return nil, err
		}
		st, err := next.Stat(".")
		if err != nil || !os.SameFile(st, lst) {
			_ = next.Close()
			return nil, ErrNotRegular
		}
		_ = root.Close()
		root = next
	}
	name := rest[len(rest)-1]
	lst, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !lst.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	f, err := root.OpenFile(name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return sameOrClose(f, lst)
}

// sameOrClose returns f when it is the file that was checked, else closes it.
func sameOrClose(f *os.File, checked fs.FileInfo) (*os.File, error) {
	st, err := f.Stat()
	if err == nil && !os.SameFile(st, checked) {
		err = errors.Join(ErrNotRegular, errors.New("file changed while it was being opened"))
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
