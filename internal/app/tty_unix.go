//go:build linux || darwin

package app

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// noEcho disables echo on terminal fd and returns a function that restores
// the previous mode. Canonical mode and signals stay on: the kernel terminal
// driver assembles the line with Backspace editing, Ctrl-C interrupts input.
// golang.org/x/term changes the mode the same way, but its ReadPassword
// collects input into a growing slice: on capacity growth the previous
// arrays with the start of the secret stay on the heap without zeroing.
func noEcho(fd uintptr) (func() error, error) {
	old, err := unix.IoctlGetTermios(int(fd), ioctlGetTermios)
	if err != nil {
		return nil, err
	}
	t := *old
	t.Lflag &^= unix.ECHO
	t.Lflag |= unix.ICANON | unix.ISIG
	t.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(int(fd), ioctlSetTermios, &t); err != nil {
		return nil, err
	}
	return func() error { return unix.IoctlSetTermios(int(fd), ioctlSetTermios, old) }, nil
}

// ttyReader reads the terminal through the file itself: read(2) places the
// bytes directly into the caller's buffer.
func ttyReader(f *os.File) io.Reader { return f }
