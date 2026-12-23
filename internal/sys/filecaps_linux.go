package sys

import (
	"errors"
	"fmt"
	"syscall"
)

// oPath opens a file as a place only: nothing in it can be read. The syscall
// package lacks the name on some processors; the value is the same on all.
const oPath = 0x200000

// FileCaps returns the raw security.capability attribute of a regular file,
// or nil when it has none (see System). The file is held by an O_PATH
// descriptor, so its contents are never opened, and O_NOFOLLOW with the check
// of the type refuses a symbolic link.
func (l *Live) FileCaps(path string) ([]byte, error) {
	fd, err := syscall.Open(path, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(fd) }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, ErrNotRegular
	}
	buf := make([]byte, 64) // the largest known form is 24 bytes
	n, err := syscall.Getxattr(fmt.Sprintf("/proc/self/fd/%d", fd), "security.capability", buf)
	switch {
	case errors.Is(err, syscall.ENODATA), errors.Is(err, syscall.ENOTSUP):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("read security.capability: %v", err)
	}
	return buf[:n], nil
}
