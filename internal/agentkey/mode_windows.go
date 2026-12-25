//go:build windows

package agentkey

import "os"

// looseMode is always false on Windows: Go reports no POSIX permission bits
// there. The key file sits in the user's profile directory, whose access
// rules limit it to that user.
func looseMode(os.FileMode) bool { return false }

func ownedByAnotherUser(os.FileInfo) bool { return false }
