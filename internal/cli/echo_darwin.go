package cli

import "golang.org/x/sys/unix"

// The ioctls that read and set a terminal's attributes on macOS.
const (
	ioctlReadTermios  = unix.TIOCGETA
	ioctlWriteTermios = unix.TIOCSETA
)
