//go:build unix

package sign

import (
	"os"
	"syscall"
)

func ownedByEUID(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Geteuid()
}

// linkSafeDir reports whether a symlink found in the folder st describes can
// be trusted: only root or the effective user can create or replace entries
// there (their folder, and not writable by group or others).
func linkSafeDir(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && (s.Uid == 0 || int(s.Uid) == os.Geteuid()) && st.Mode().Perm()&0o022 == 0
}

// openKeyFlags keep the key open from following a link or blocking on a FIFO.
const openKeyFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

const strictPerms = true
