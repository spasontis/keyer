package secret

import (
	"bytes"
	"errors"
	"testing"
)

type recLocker struct{ locked, unlocked int }

func (r *recLocker) Lock([]byte) error   { r.locked++; return nil }
func (r *recLocker) Unlock([]byte) error { r.unlocked++; return nil }

func TestTakeWipesSource(t *testing.T) {
	src := []byte("secret")
	b := Take(src)
	if !bytes.Equal(b.Bytes(), []byte("secret")) {
		t.Fatal("copy mismatch")
	}
	if !bytes.Equal(src, make([]byte, len(src))) {
		t.Fatal("source not zeroed")
	}
	inner := b.Bytes()
	b.Destroy()
	if !bytes.Equal(inner, make([]byte, len(inner))) || b.Len() != 0 {
		t.Fatal("buffer not zeroed")
	}
	b.Destroy()
}

func TestLocker(t *testing.T) {
	r := &recLocker{}
	SetLocker(r)
	defer SetLocker(nil)
	b := New(32)
	if !b.Locked() {
		t.Fatal("not locked")
	}
	b.Destroy()
	if r.locked != 1 || r.unlocked != 1 {
		t.Fatalf("lock %d unlock %d", r.locked, r.unlocked)
	}
	SetLocker(nil)
	if New(8).Locked() {
		t.Fatal("stub locked memory")
	}
}

func TestHardenDefault(t *testing.T) {
	if err := Harden(); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("stub: %v", err)
	}
}

func TestRandomEqual(t *testing.T) {
	a, _ := Random(32)
	b, _ := Random(32)
	if a.Equal(b) || !a.Equal(a) {
		t.Fatal("Equal")
	}
}
