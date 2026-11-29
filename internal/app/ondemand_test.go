package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/spasontis/keyer/internal/vault"
)

type fakePrompter struct {
	mu    sync.Mutex
	texts []string
	err   error
}

func (f *fakePrompter) Prompt(_ context.Context, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.texts = append(f.texts, text)
	return f.err
}

func (f *fakePrompter) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.texts) }

func (e *env) keyCalls() int {
	e.p.auth.mu.Lock()
	defer e.p.auth.mu.Unlock()
	return e.p.auth.calls
}

// prepareClient opens sessions, writes settings with client c and closes it.
func (e *env) prepareClient() {
	e.t.Helper()
	ctx := ctxT(e.t)
	e.p.auth.insert("dev1")
	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	settings := fmt.Sprintf(`{"format":1,"clients":[{"name":"c","exec":[%q,"--x"]}],"ssh":{}}`, fk("c"))
	e.must(os.WriteFile(vault.SettingsPath(e.fake("sessions").MountPoint()), []byte(settings), 0o600))
	e.must(e.a.Close(ctx, "sessions"))
}

func TestOpenIfClosed(t *testing.T) {
	e := newEnv(t)
	e.setup()
	w := e.startWatcher()
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	before := e.keyCalls()
	e.must(e.a.Open(ctx, "sessions", OpenOptions{IfClosed: true}))
	if e.state("sessions") != vault.StateOpen || e.keyCalls() == before {
		t.Fatal("closed place not opened by touch")
	}
	before = e.keyCalls()
	e.must(e.a.Open(ctx, "sessions", OpenOptions{IfClosed: true}))
	if e.keyCalls() != before {
		t.Fatal("key queried for an open place")
	}
	if got := w.Status().Registered; len(got) != 1 || got[0] != "sessions" {
		t.Fatalf("registration %v", got)
	}
	// Wrong vault label: not success.
	e.must(os.WriteFile(filepath.Join(e.fake("sessions").MountPoint(), vault.IDFile), []byte("other\n"), 0o600))
	if err := e.a.Open(ctx, "sessions", OpenOptions{IfClosed: true}); err == nil {
		t.Fatal("foreign vault label accepted")
	}
}

func TestRunInOpensClosedPlace(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	e.prepareClient()
	var started [][]string
	e.a.Start = func(argv []string) error { started = append(started, argv); return nil }
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	e.must(e.a.Run(ctx, "sessions/c", []string{"arg"}))
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("place not opened")
	}
	if len(started) != 1 || strings.Join(started[0], " ") != fk("c")+" --x arg" {
		t.Fatalf("started %v", started)
	}
	// Already open: no key request, the client starts.
	before := e.keyCalls()
	e.must(e.a.Run(ctx, "sessions/c", nil))
	if e.keyCalls() != before || len(started) != 2 {
		t.Fatalf("second run: key calls %d, started %d", e.keyCalls()-before, len(started))
	}
	// The plain form still searches the open vaults.
	e.must(e.a.Run(ctx, "c", nil))
	if len(started) != 3 {
		t.Fatal("plain run did not start")
	}
	if err := e.a.Run(ctx, "sessions/missing", nil); err == nil {
		t.Fatal("unknown client started")
	}
	for _, bad := range []string{"/c", "sessions/", "all/c", "a/b/c"} {
		if err := e.a.Run(ctx, bad, nil); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRunInOpenFailureStartsNothing(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	e.prepareClient()
	started := 0
	e.a.Start = func([]string) error { started++; return nil }
	ctx := ctxT(t)
	// Only the foreign key is inserted: the open fails.
	e.p.auth.insert("dev2")
	if err := e.a.Run(ctx, "sessions/c", nil); err == nil {
		t.Fatal("run without opening succeeded")
	}
	// Cancelled.
	e.p.auth.insert("dev1")
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := e.a.Run(cctx, "sessions/c", nil); err == nil {
		t.Fatal("cancelled run succeeded")
	}
	if started != 0 {
		t.Fatalf("client started %d times", started)
	}
	if e.state("sessions") != vault.StateClosed {
		t.Fatal("vault open after failed run")
	}
}

func TestTouchNotificationOnlyWithoutTerminal(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	pr := &fakePrompter{}
	e.p.prompt = pr
	ctx := ctxT(t)
	// Opens and closes in a terminal.
	e.prepareClient()
	if pr.count() != 0 {
		t.Fatal("notification in a terminal")
	}
	e.a.Terminal = func(any) bool { return false }
	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	if pr.count() != 1 || pr.texts[0] != "sessions: touch the key" {
		t.Fatalf("notifications %v", pr.texts)
	}
	// A failed notification does not stop the open.
	e.must(e.a.Close(ctx, "sessions"))
	pr.err = errors.New("no notification daemon")
	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("failed notification blocked the open")
	}
	if !strings.Contains(e.a.Err.(*bytes.Buffer).String(), "WARNING: touch notification") {
		t.Fatal("no warning")
	}
}
