package secret

import (
	"errors"
	"testing"
)

func fakeLocker(fail map[uintptr]bool) (*VirtualLocker, map[uintptr]int) {
	calls := map[uintptr]int{}
	m := &VirtualLocker{pages: map[uintptr]int{}, size: 4096}
	m.lock = func(p, _ uintptr) error {
		if fail[p] {
			return errors.New("refused")
		}
		calls[p]++
		return nil
	}
	m.unlock = func(p, _ uintptr) error {
		calls[p]--
		return nil
	}
	return m, calls
}

func TestVirtualLockerPageCount(t *testing.T) {
	m, calls := fakeLocker(nil)
	page := make([]byte, 8192)
	a, b := page[10:20], page[30:40]
	if err := m.Lock(a); err != nil {
		t.Fatal(err)
	}
	if err := m.Lock(b); err != nil {
		t.Fatal(err)
	}
	first, _ := m.span(a)
	if calls[first] != 1 || m.Pages() < 1 {
		t.Fatalf("page locked %d times", calls[first])
	}
	if err := m.Unlock(a); err != nil {
		t.Fatal(err)
	}
	if calls[first] != 1 {
		t.Fatal("page unlocked while a second buffer is on it")
	}
	if err := m.Unlock(b); err != nil {
		t.Fatal(err)
	}
	if calls[first] != 0 || m.Pages() != 0 {
		t.Fatal("page not unlocked after the last buffer")
	}
}

func TestVirtualLockerRollback(t *testing.T) {
	big := make([]byte, 3*4096)
	m0 := &VirtualLocker{size: 4096}
	first, last := m0.span(big)
	m, calls := fakeLocker(map[uintptr]bool{last: true})
	if err := m.Lock(big); err == nil {
		t.Fatal("failure on the last page returned no error")
	}
	if m.Pages() != 0 || calls[first] != 0 {
		t.Fatal("pages remain locked after the failure")
	}
}

func TestVirtualLockerReal(t *testing.T) {
	m := NewVirtualLocker()
	b := make([]byte, 32)
	if err := m.Lock(b); err != nil {
		t.Fatalf("VirtualLock: %v", err)
	}
	if err := m.Unlock(b); err != nil {
		t.Fatalf("VirtualUnlock: %v", err)
	}
}
