package secret

import "golang.org/x/sys/unix"

// Mlocker is a PageLocker backed by mlock(2) and munlock(2).
type Mlocker = PageLocker

// NewMlocker locks memory with the mlock and munlock system calls.
func NewMlocker() *Mlocker { return NewPageLocker(sysMlock, sysMunlock) }

// The page address is passed to the kernel as a number: converting uintptr
// to unsafe.Pointer for a page outside a Go object would be invalid.
func sysMlock(page, size uintptr) error {
	if _, _, e := unix.Syscall(unix.SYS_MLOCK, page, size, 0); e != 0 {
		return e
	}
	return nil
}

func sysMunlock(page, size uintptr) error {
	if _, _, e := unix.Syscall(unix.SYS_MUNLOCK, page, size, 0); e != 0 {
		return e
	}
	return nil
}
