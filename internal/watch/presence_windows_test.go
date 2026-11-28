package watch

import (
	"testing"
	"unsafe"
)

// cfgmgr32 struct layout on 64-bit targets.
func TestCMLayout(t *testing.T) {
	if s := unsafe.Sizeof(cmNotifyFilter{}); s != 416 {
		t.Fatalf("CM_NOTIFY_FILTER: %d bytes, want 416", s)
	}
	if cmEventLinkOffset != 24 {
		t.Fatalf("CM_NOTIFY_EVENT_DATA.SymbolicLink: offset %d, want 24", cmEventLinkOffset)
	}
}

func TestInterfaceClasses(t *testing.T) {
	cs, err := interfaceClasses()
	if err != nil || len(cs) != 2 {
		t.Fatalf("%v %v", cs, err)
	}
}

func TestSinkOverflow(t *testing.T) {
	s := &sink{ch: make(chan Event, 1), overflow: make(chan struct{})}
	s.push(Event{})
	s.push(Event{}) // insertion does not fit: not a failure
	select {
	case <-s.overflow:
		t.Fatal("insertion overflow caused failure")
	default:
	}
	s.push(Event{Removed: true})
	s.push(Event{Removed: true})
	select {
	case <-s.overflow:
	default:
		t.Fatal("lost removal did not cause failure")
	}
}

// Compile-time size check (see fido/webauthn_windows_test.go).
const (
	_ = uintptr(unsafe.Sizeof(cmNotifyFilter{})-416) + uintptr(416-unsafe.Sizeof(cmNotifyFilter{}))
	_ = uintptr(cmEventLinkOffset-24) + uintptr(24-cmEventLinkOffset)
)
