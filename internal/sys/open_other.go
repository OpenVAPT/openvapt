//go:build !unix

package sys

import (
	"errors"
	"os"
)

func openRead(path string, noFollow bool) (*os.File, error) {
	if noFollow {
		if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("refused: symlink")
		}
	}
	return os.Open(path)
}

func openDir(path string) (*os.File, error) { return openRead(path, false) }

func openDirIn(r *os.Root, rel string) (*os.File, error) { return r.Open(rel) }

// openNoSymlinks has no ownership information to find the first folder a
// non-root user can write on this system, so only the final component is
// checked. Scans run on Linux only; this keeps other platforms building.
func openNoSymlinks(path string) (*os.File, error) { return openRead(path, true) }
