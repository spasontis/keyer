package asks

import (
	"strings"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/ipc"
)

func recv(t *testing.T, ch <-chan ipc.Ask) ipc.Ask {
	t.Helper()
	select {
	case a, ok := <-ch:
		if !ok {
			t.Fatal("channel closed")
		}
		return a
	case <-time.After(2 * time.Second):
		t.Fatal("no change")
	}
	return ipc.Ask{}
}

func TestBeginUpdateStream(t *testing.T) {
	var b Broker
	snap, ch, cancel := b.Subscribe()
	defer cancel()
	if len(snap) != 0 {
		t.Fatalf("snapshot %v", snap)
	}
	a, n, err := b.Begin(ipc.Ask{Subject: "work", Source: "agent · api", State: "ok"})
	if err != nil || n != 1 || a.ID == 0 || a.State != ipc.AskPending {
		t.Fatalf("%+v %d %v", a, n, err)
	}
	if got := recv(t, ch); got != a {
		t.Fatalf("%+v", got)
	}
	if err := b.Update(ipc.Ask{ID: a.ID, State: ipc.AskQueued}); err != nil {
		t.Fatal(err)
	}
	if got := recv(t, ch); got.State != ipc.AskQueued || got.Subject != "work" {
		t.Fatalf("%+v", got)
	}
	if snap, _, c2 := b.Subscribe(); len(snap) != 1 || snap[0].State != ipc.AskQueued {
		t.Fatalf("queued request not in snapshot: %v", snap)
	} else {
		c2()
	}
	if err := b.Update(ipc.Ask{ID: a.ID, State: ipc.AskMiss, Left: 2}); err != nil {
		t.Fatal(err)
	}
	if got := recv(t, ch); got.State != ipc.AskMiss || got.Left != 2 || got.Subject != "work" {
		t.Fatalf("%+v", got)
	}
	if err := b.Update(ipc.Ask{ID: a.ID, State: ipc.AskOK}); err != nil {
		t.Fatal(err)
	}
	if got := recv(t, ch); got.State != ipc.AskOK || got.Left != 0 {
		t.Fatalf("%+v", got)
	}
	if err := b.Update(ipc.Ask{ID: a.ID, State: ipc.AskOK}); err != ErrUnknown {
		t.Fatalf("final request kept: %v", err)
	}
	if snap, _, c2 := b.Subscribe(); len(snap) != 0 {
		t.Fatalf("final request in snapshot: %v", snap)
	} else {
		c2()
	}
}

func TestUpdateRejectsStates(t *testing.T) {
	var b Broker
	a, _, _ := b.Begin(ipc.Ask{Subject: "x"})
	for _, s := range []string{"", "open", ipc.AskExpired} {
		if err := b.Update(ipc.Ask{ID: a.ID, State: s}); err != ErrState {
			t.Fatalf("%q: %v", s, err)
		}
	}
}

func TestSnapshotHoldsPending(t *testing.T) {
	var b Broker
	a1, _, _ := b.Begin(ipc.Ask{Subject: "one"})
	a2, _, _ := b.Begin(ipc.Ask{Subject: "two"})
	snap, _, cancel := b.Subscribe()
	defer cancel()
	if len(snap) != 2 || snap[0].ID != a1.ID || snap[1].ID != a2.ID {
		t.Fatalf("%v", snap)
	}
	if b.Followers() != 1 {
		t.Fatal("followers")
	}
	cancel()
	if b.Followers() != 0 {
		t.Fatal("cancel kept the panel")
	}
}

func TestExpire(t *testing.T) {
	b := Broker{Expire: 20 * time.Millisecond}
	_, ch, cancel := b.Subscribe()
	defer cancel()
	a, _, _ := b.Begin(ipc.Ask{Subject: "gone"})
	recv(t, ch)
	if got := recv(t, ch); got.ID != a.ID || got.State != ipc.AskExpired {
		t.Fatalf("%+v", got)
	}
	if err := b.Update(ipc.Ask{ID: a.ID, State: ipc.AskOK}); err != ErrUnknown {
		t.Fatal(err)
	}
}

func TestFull(t *testing.T) {
	var b Broker
	for i := 0; i < MaxPending; i++ {
		if _, _, err := b.Begin(ipc.Ask{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := b.Begin(ipc.Ask{}); err != ErrFull {
		t.Fatal(err)
	}
}

func TestSlowPanelDropped(t *testing.T) {
	var b Broker
	_, ch, cancel := b.Subscribe()
	defer cancel()
	a, _, _ := b.Begin(ipc.Ask{})
	for i := 0; i < subBuffer+1; i++ {
		_ = b.Update(ipc.Ask{ID: a.ID, State: ipc.AskMiss})
	}
	n := 0
	for range ch {
		n++
	}
	if n != subBuffer || b.Followers() != 0 {
		t.Fatalf("%d %d", n, b.Followers())
	}
}

func TestClean(t *testing.T) {
	if got := Clean(" a\x1b[31mb\nc "); got != "a[31mbc" {
		t.Fatalf("%q", got)
	}
	long := strings.Repeat("\u00e9", 100)
	if got := Clean(long); len(got) > MaxText || !strings.HasPrefix(long, got) {
		t.Fatalf("%d", len(got))
	}
}
