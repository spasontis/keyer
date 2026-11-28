//go:build darwin

package secret

import "testing"

// Locking with the real mlock: a small buffer within RLIMIT_MEMLOCK.
// Harden is not called here: PT_DENY_ATTACH is irreversible for the test
// process.
func TestMemLocker(t *testing.T) {
	m := NewMemLocker()
	SetLocker(m)
	defer SetLocker(nil)
	b := New(64)
	if !b.Locked() {
		t.Fatal("mlock did not lock the buffer")
	}
	copy(b.Bytes(), "probe")
	inner := b.Bytes()
	if m.Pages() == 0 {
		t.Fatal("no pages locked")
	}
	b.Destroy()
	if m.Pages() != 0 {
		t.Fatal("pages still locked")
	}
	for _, c := range inner {
		if c != 0 {
			t.Fatal("buffer not zeroed")
		}
	}
	if err := m.Lock(nil); err != nil {
		t.Fatal(err)
	}
}
