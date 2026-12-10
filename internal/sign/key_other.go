//go:build !unix

package sign

import "os"

// On systems without POSIX ownership, permission bits are not meaningful;
// the symlink and exclusive-create rules still apply.
func ownedByEUID(os.FileInfo) bool { return true }

// linkSafeDir cannot be decided without ownership, so links on the way to
// the key folder are followed as before on these systems.
func linkSafeDir(os.FileInfo) bool { return true }

const openKeyFlags = 0

const strictPerms = false
