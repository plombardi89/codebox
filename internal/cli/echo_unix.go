//go:build linux || darwin

package cli

import "golang.org/x/sys/unix"

// echoOff turns the echo of the terminal fd off, as golang.org/x/term's
// ReadPassword does -- keeping line editing, and Ctrl-C as an interrupt --
// and returns a function that puts the terminal back as it was.
//
// Unlike ReadPassword, it changes the terminal before the caller prompts and
// reads, so that nothing typed after the prompt is echoed, and the terminal
// is restored by the caller alone, whenever it chooses: a read it abandons
// cannot turn echo off again after it has been restored.
func echoOff(fd int) (restore func() error, err error) {
	saved, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return nil, err
	}

	quiet := *saved
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG
	quiet.Iflag |= unix.ICRNL

	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &quiet); err != nil {
		return nil, err
	}

	return func() error { return unix.IoctlSetTermios(fd, ioctlWriteTermios, saved) }, nil
}
