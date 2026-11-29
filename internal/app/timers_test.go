package app

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/watch"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestMaxOpenClosesPlaceAndCascade(t *testing.T) {
	e := levelEnv(t, map[string]string{"sessions": "", "secret": "", "low": ""})
	clk := &testClock{t: time.Now()}
	// The watchdog uses the same clock: a long timeout keeps the jumps from
	// looking like a stalled loop.
	e.tune = func(w *watch.Watcher) {
		w.Now, w.TimerInterval, w.Watchdog = clk.now, 10*time.Millisecond, 24*time.Hour
	}
	w := e.startWatcher()
	// The timers come from the settings read at open: write them first.
	e.openWith("sessions", `,"level":2,"max_open":30`)
	e.openWith("secret", `,"level":5`)
	e.openWith("low", "")
	ctx := ctxT(t)
	e.must(e.a.Close(ctx, "sessions"))
	e.must(e.a.Close(ctx, "secret"))
	e.openWith("sessions", `,"level":2,"max_open":30`)
	e.openWith("secret", `,"level":5`)
	clk.add(29 * time.Minute)
	time.Sleep(50 * time.Millisecond)
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("closed before max_open")
	}
	clk.add(time.Minute)
	eventually(t, "max_open close", func() bool {
		return e.state("sessions") == vault.StateClosed && e.state("secret") == vault.StateClosed
	})
	if e.state("low") != vault.StateOpen {
		t.Fatal("lower level closed by max_open")
	}
	if e.p.r.count("lock") != 0 {
		t.Fatal("timer close locked the screen")
	}
	eventually(t, "registrations dropped", func() bool {
		r := w.Status().Registered
		return len(r) == 1 && r[0] == "low"
	})
	found := false
	for _, en := range journalEntries(t, e) {
		if en.Event == journal.CloseTimer && en.Place == "sessions" && en.Detail == watch.TimerMaxOpen {
			found = true
		}
	}
	if !found {
		t.Fatal("close-timer not journaled")
	}
}

func TestOpenRegistersTimers(t *testing.T) {
	e := levelEnv(t, map[string]string{"sessions": ""})
	e.startWatcher()
	e.openWith("sessions", `,"max_open":30,"idle_close":5`)
	p, h, err := e.a.placeWithHeader(e.p.layout, "sessions")
	e.must(err)
	r := registerRequest(p, h, e.a.openSettings(p), true)
	if r.MaxOpen != 30 || r.IdleClose != 5 || !r.Fresh {
		t.Fatalf("request %+v", r)
	}
	// Invalid settings: no timers, a WARNING, the vault stays open.
	e.must(os.WriteFile(vault.SettingsPath(p.v.MountPoint()), []byte(`{"format":1,"clients":[],"ssh":{},"max_open":-1}`), 0o600))
	if s := e.a.openSettings(p); s != nil {
		t.Fatal("invalid settings accepted")
	}
	if !strings.Contains(e.a.Err.(*bytes.Buffer).String(), "WARNING: sessions: settings") {
		t.Fatal("no warning")
	}
	if err := e.a.checkRegister(context.Background(), e.p.layout, registerRequestWith(r, config.MaxTimerMinutes+1)); err == nil {
		t.Fatal("timer above the bound accepted")
	}
}

func registerRequestWith(r ipc.Request, maxOpen int) ipc.Request {
	r.MaxOpen = maxOpen
	return r
}
