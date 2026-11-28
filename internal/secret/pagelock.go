package secret

import (
	"os"
	"sync"
	"unsafe"
)

// PageLocker locks buffer pages in RAM with OS system calls: mlock on Linux
// and macOS, VirtualLock on Windows.
//
// These calls do not count references: unlocking applies to the whole page
// at once. Several small Go heap buffers share one page, so locking is
// counted per page: a page is unlocked when no locked buffer remains on it.
// The Go garbage collector does not move heap objects, so a buffer address
// is stable until Destroy.
type PageLocker struct {
	mu    sync.Mutex
	pages map[uintptr]int
	size  uintptr

	// lock and unlock are system calls on a single page; the page address is
	// passed as a number. Replaced in tests.
	lock, unlock func(page, size uintptr) error
}

// NewPageLocker locks memory with lock and unlock calls on a single page.
func NewPageLocker(lock, unlock func(page, size uintptr) error) *PageLocker {
	return &PageLocker{pages: map[uintptr]int{}, size: uintptr(os.Getpagesize()), lock: lock, unlock: unlock}
}

func (m *PageLocker) span(b []byte) (first, last uintptr) {
	start := uintptr(unsafe.Pointer(unsafe.SliceData(b)))
	first = start &^ (m.size - 1)
	last = (start + uintptr(len(b)) - 1) &^ (m.size - 1)
	return first, last
}

// Lock locks the pages of b. On error no new page is locked and the
// counters are unchanged.
func (m *PageLocker) Lock(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	first, last := m.span(b)
	var done []uintptr
	for p := first; p <= last; p += m.size {
		if m.pages[p] == 0 {
			if err := m.lock(p, m.size); err != nil {
				for _, q := range done {
					if m.pages[q] == 0 {
						_ = m.unlock(q, m.size)
					}
				}
				return err
			}
		}
		done = append(done, p)
	}
	for _, p := range done {
		m.pages[p]++
	}
	return nil
}

// Unlock unlocks the pages of b that hold no other locked buffers.
func (m *PageLocker) Unlock(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	first, last := m.span(b)
	var firstErr error
	for p := first; p <= last; p += m.size {
		n := m.pages[p]
		switch {
		case n > 1:
			m.pages[p] = n - 1
		case n == 1:
			delete(m.pages, p)
			if err := m.unlock(p, m.size); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Pages returns the number of locked pages (used by tests and keyer check).
func (m *PageLocker) Pages() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pages)
}
