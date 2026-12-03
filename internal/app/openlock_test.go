package app

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/vault"
)

// Two opens of one place: the second waits for the whole first open and
// then finds the place open, without a touch and without closing the vault
// the first one mounted.
func TestOpenWaitsForOpenOfSamePlace(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	touching := make(chan struct{})
	proceed := make(chan struct{})
	var once sync.Once
	e.p.auth.before = func() {
		once.Do(func() {
			close(touching)
			<-proceed
		})
	}
	before := e.keyCalls()
	first := make(chan error, 1)
	go func() { first <- e.a.Open(ctx, "sessions", OpenOptions{}) }()
	<-touching

	errB := &bytes.Buffer{}
	b := &App{P: e.a.P, In: e.a.In, Out: &bytes.Buffer{}, Err: errB, Terminal: e.a.Terminal,
		TouchTimeout: e.a.TouchTimeout, TouchPause: e.a.TouchPause, VaultTimeout: e.a.VaultTimeout}
	second := make(chan error, 1)
	go func() { second <- b.Open(ctx, "sessions", OpenOptions{IfClosed: true}) }()
	select {
	case err := <-second:
		t.Fatalf("second open ended while the first waits for a touch: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	close(proceed)
	e.must(<-first)
	if err := <-second; err != nil {
		t.Fatalf("second open: %v; %s", err, errB)
	}
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("the vault of the first open was closed")
	}
	if n := e.keyCalls() - before; n != 1 {
		t.Fatalf("key asked %d times, want 1", n)
	}
	if !bytes.Contains(errB.Bytes(), []byte("already open, key not queried")) {
		t.Fatalf("second open output: %s", errB)
	}
}
