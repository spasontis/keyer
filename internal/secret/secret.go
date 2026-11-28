// Package secret keeps secrets in locked memory and zeroes them after use.
// A secret is never converted to string: strings are immutable and are
// copied by the garbage collector.
package secret

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
)

// ErrNotImplemented means the platform part is not registered.
var ErrNotImplemented = errors.New("not implemented on this OS")

// Locker locks memory in RAM: mlock on Linux and macOS, VirtualLock on
// Windows. Implementation in mlock_<os>.go, registered with SetLocker.
type Locker interface {
	Lock(b []byte) error
	Unlock(b []byte) error
}

// Hardener disables core dumps and debugging of the process by the same
// user: prctl(PR_SET_DUMPABLE, 0) and RLIMIT_CORE=0 on Linux, PT_DENY_ATTACH
// on macOS, exclusion from error reporting on Windows. Implementation in
// harden_<os>.go.
type Hardener interface {
	Harden() error
}

type unimplemented struct{}

func (unimplemented) Lock([]byte) error   { return ErrNotImplemented }
func (unimplemented) Unlock([]byte) error { return ErrNotImplemented }
func (unimplemented) Harden() error       { return ErrNotImplemented }

var (
	mu       sync.RWMutex
	locker   Locker   = unimplemented{}
	hardener Hardener = unimplemented{}
)

// SetLocker sets the memory locker. nil restores the refusing stub.
func SetLocker(l Locker) {
	mu.Lock()
	defer mu.Unlock()
	if l == nil {
		l = unimplemented{}
	}
	locker = l
}

// SetHardener sets process hardening. nil restores the refusing stub.
func SetHardener(h Hardener) {
	mu.Lock()
	defer mu.Unlock()
	if h == nil {
		h = unimplemented{}
	}
	hardener = h
}

// Harden enables process hardening. An error means there is no protection,
// and the caller refuses to handle secrets.
func Harden() error {
	mu.RLock()
	h := hardener
	mu.RUnlock()
	return h.Harden()
}

// MaxLocked is the upper bound of locked memory one command holds at once:
// fido2-assert input 4 KiB, output 64 KiB, phrase input, and buffers for
// keys, hashes and the vault password. Platform.Harden checks that this much
// memory can be locked (RLIMIT_MEMLOCK on Linux and macOS).
const MaxLocked = 128 << 10

// ErrNotLocked means secret memory is not locked while locking is required.
var ErrNotLocked = errors.New("secret memory not locked in RAM (mlock failed, RLIMIT_MEMLOCK)")

var strict atomic.Bool

// RequireLock makes locking mandatory: NewLocked refuses when the buffer is
// not locked. Enabled by Platform.Harden after a successful check.
func RequireLock(on bool) { strict.Store(on) }

// LockRequired reports whether locking is mandatory.
func LockRequired() bool { return strict.Load() }

// ProbeLock allocates and locks n bytes, then releases them. An error means
// this much memory cannot be locked.
func ProbeLock(n int) error {
	b := New(n)
	defer b.Destroy()
	if !b.Locked() {
		return fmt.Errorf("%w: probe %d KiB", ErrNotLocked, n>>10)
	}
	return nil
}

// Buffer is a fixed-length secret in locked memory.
// The zero value and a destroyed buffer are empty.
type Buffer struct {
	b      []byte
	locked bool
}

// New allocates a buffer of n zero bytes and tries to lock it in RAM.
// A locking failure is not an error: Locked reports the result.
func New(n int) *Buffer {
	if n < 0 {
		n = 0
	}
	buf := &Buffer{b: make([]byte, n)}
	if n > 0 {
		mu.RLock()
		l := locker
		mu.RUnlock()
		buf.locked = l.Lock(buf.b) == nil
	}
	return buf
}

// NewLocked is New with a locking check: when locking is mandatory
// (RequireLock), an unlocked buffer is destroyed and ErrNotLocked is
// returned.
func NewLocked(n int) (*Buffer, error) {
	b := New(n)
	if n > 0 && !b.Locked() && LockRequired() {
		b.Destroy()
		return nil, fmt.Errorf("%w: buffer %d bytes", ErrNotLocked, n)
	}
	return b, nil
}

// Random creates a buffer of n random bytes from crypto/rand.
func Random(n int) (*Buffer, error) {
	buf := New(n)
	if _, err := io.ReadFull(rand.Reader, buf.b); err != nil {
		buf.Destroy()
		return nil, fmt.Errorf("random bytes: %w", err)
	}
	return buf, nil
}

// Take copies p into a new buffer and zeroes p.
func Take(p []byte) *Buffer {
	buf := New(len(p))
	copy(buf.b, p)
	Wipe(p)
	return buf
}

// Bytes returns the contents without copying. The slice is valid until
// Destroy.
func (s *Buffer) Bytes() []byte {
	if s == nil {
		return nil
	}
	return s.b
}

// Len returns the secret length.
func (s *Buffer) Len() int {
	if s == nil {
		return 0
	}
	return len(s.b)
}

// Locked reports whether the buffer memory is locked.
func (s *Buffer) Locked() bool { return s != nil && s.locked }

// Equal compares buffers in constant time.
func (s *Buffer) Equal(o *Buffer) bool {
	return subtle.ConstantTimeCompare(s.Bytes(), o.Bytes()) == 1
}

// Destroy zeroes and releases the buffer. A repeated call is safe.
func (s *Buffer) Destroy() {
	if s == nil || s.b == nil {
		return
	}
	Wipe(s.b)
	if s.locked {
		mu.RLock()
		l := locker
		mu.RUnlock()
		_ = l.Unlock(s.b)
	}
	s.b = nil
	s.locked = false
}

// Wipe zeroes the slice. runtime.KeepAlive keeps the compiler from dropping
// the writes.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
