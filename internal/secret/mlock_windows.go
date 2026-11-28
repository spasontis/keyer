package secret

import "golang.org/x/sys/windows"

// VirtualLocker is a PageLocker backed by VirtualLock and VirtualUnlock. The
// amount of locked memory is bounded by the process minimum working set;
// Keyer secrets take a few kilobytes, so the limit is not reached (estimate).
type VirtualLocker = PageLocker

// NewVirtualLocker locks memory with VirtualLock and VirtualUnlock.
func NewVirtualLocker() *VirtualLocker {
	return NewPageLocker(windows.VirtualLock, windows.VirtualUnlock)
}
