package app

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// noEcho disables console echo and returns a function that restores the
// previous mode. Line input and Ctrl-C processing stay on: the console
// assembles the line with Backspace editing. golang.org/x/term.ReadPassword
// is not used: it collects input into a growing slice, and the previous
// arrays with the start of the secret stay on the heap without zeroing.
func noEcho(fd uintptr) (func() error, error) {
	h := windows.Handle(fd)
	var old uint32
	if err := windows.GetConsoleMode(h, &old); err != nil {
		return nil, err
	}
	mode := old &^ windows.ENABLE_ECHO_INPUT
	mode |= windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(h, mode); err != nil {
		return nil, err
	}
	return func() error { return windows.SetConsoleMode(h, old) }, nil
}

// ttyReader reads the console through ReadFile directly. os.File.Read on a
// console goes through ReadConsole with intermediate UTF-16 buffers inside
// package os that are not zeroed; ReadFile places the bytes directly into the
// caller's buffer (golang.org/x/term reads the same way).
func ttyReader(f *os.File) io.Reader { return consoleReader(windows.Handle(f.Fd())) }

type consoleReader windows.Handle

func (h consoleReader) Read(p []byte) (int, error) {
	var n uint32
	if err := windows.ReadFile(windows.Handle(h), p, &n, nil); err != nil {
		return int(n), err
	}
	if n == 0 && len(p) > 0 {
		return 0, io.EOF
	}
	return int(n), nil
}
