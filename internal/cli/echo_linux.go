package cli

import "golang.org/x/sys/unix"

// The ioctls that read and set a terminal's attributes on Linux.
const (
	ioctlReadTermios  = unix.TCGETS
	ioctlWriteTermios = unix.TCSETS
)
