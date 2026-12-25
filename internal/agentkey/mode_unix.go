//go:build !windows

package agentkey

import (
	"os"
	"syscall"
)

// looseMode reports whether group or other accounts have any access.
func looseMode(mode os.FileMode) bool { return mode.Perm()&0o077 != 0 }

// ownedByAnotherUser reports whether the file's owner is not this user.
func ownedByAnotherUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) != os.Getuid()
}
