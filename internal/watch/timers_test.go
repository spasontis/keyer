package watch

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/journal"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeIdle struct {
	mu  sync.Mutex
	d   time.Duration
	err error
	n   int
}

func (f *fakeIdle) set(d time.Duration, err error) { f.mu.Lock(); f.d, f.err = d, err; f.mu.Unlock() }
func (f *fakeIdle) Idle(context.Context) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return f.d, f.err
}

// placeCloses records timer closes; above maps a place to the places its
// cascade closes too.
type placeCloses struct {
	mu      sync.Mutex
	reasons []string
	above   map[string][]string
	err     error
}

func (p *placeCloses) fn(_ context.Context, place, reason string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reasons = append(p.reasons, reason)
	return append([]string{place}, p.above[place]...), p.err
}

func (p *placeCloses) list() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.reasons, ",")
}

func newTimerWatcher(t *testing.T) (*Watcher, *fakeClock, *fakeIdle, *placeCloses, *closes, *journal.Memory) {
	t.Helper()
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	idle := &fakeIdle{}
	pc := &placeCloses{above: map[string][]string{}}
	all := &closes{}
	j := &journal.Memory{}
	w := &Watcher{Presence: &fakePresence{present: true}, Close: all.fn, ClosePlace: pc.fn, Idle: idle,
		Journal: j, Now: clk.now, CloseTimeout: time.Second}
	w.defaults()
	w.healthy, w.present = true, true
	return w, clk, idle, pc, all, j
}

func registered(w *Watcher) string { return strings.Join(w.Status().Registered, ",") }

func TestMaxOpenCloses(t *testing.T) {
	w, clk, idle, pc, all, j := newTimerWatcher(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(w.Register(Registration{Place: "low", MaxOpen: 60 * time.Minute, Fresh: true}))
	must(w.Register(Registration{Place: "plain", Fresh: true}))
	clk.add(59 * time.Minute)
	w.checkTimers(ctx)
	if pc.list() != "" {
		t.Fatalf("closed early: %s", pc.list())
	}
	// Re-registration of the open vault keeps the open time.
	must(w.Register(Registration{Place: "low", MaxOpen: 60 * time.Minute}))
	clk.add(time.Minute)
	w.checkTimers(ctx)
	if pc.list() != "max-open low" {
		t.Fatalf("closes %q", pc.list())
	}
	if registered(w) != "plain" {
		t.Fatalf("registered %q", registered(w))
	}
	if all.n.Load() != 0 {
		t.Fatal("timer closed everything")
	}
	if idle.n != 0 {
		t.Fatal("idle time read without idle_close")
	}
	ev := strings.Join(j.Events(), ",")
	if !strings.Contains(ev, journal.CloseTimer) {
		t.Fatalf("journal %s", ev)
	}
}

func TestFreshRegistrationRestartsMaxOpen(t *testing.T) {
	w, clk, _, pc, _, _ := newTimerWatcher(t)
	_ = w.Register(Registration{Place: "p", MaxOpen: 10 * time.Minute, Fresh: true})
	clk.add(9 * time.Minute)
	// Closed by keyer close and opened again: a fresh registration.
	_ = w.Register(Registration{Place: "p", MaxOpen: 10 * time.Minute, Fresh: true})
	clk.add(9 * time.Minute)
	w.checkTimers(context.Background())
	if pc.list() != "" {
		t.Fatalf("closed by the earlier open time: %s", pc.list())
	}
	clk.add(time.Minute)
	w.checkTimers(context.Background())
	if pc.list() != "max-open p" {
		t.Fatalf("closes %q", pc.list())
	}
}

func TestMaxOpenCascadeDropsRegistrations(t *testing.T) {
	w, clk, _, pc, _, _ := newTimerWatcher(t)
	pc.above["a-low"] = []string{"b-high"}
	_ = w.Register(Registration{Place: "a-low", MaxOpen: time.Minute, Fresh: true})
	_ = w.Register(Registration{Place: "b-high", MaxOpen: time.Minute, Fresh: true})
	_ = w.Register(Registration{Place: "c-other", Fresh: true})
	clk.add(time.Minute)
	w.checkTimers(context.Background())
	// b-high was closed by the cascade of a-low: no second close.
	if pc.list() != "max-open a-low" || registered(w) != "c-other" {
		t.Fatalf("closes %q, registered %q", pc.list(), registered(w))
	}
}

func TestTimerUnconfirmedRetries(t *testing.T) {
	w, clk, _, pc, _, _ := newTimerWatcher(t)
	pc.err = ErrUnconfirmed
	_ = w.Register(Registration{Place: "p", MaxOpen: time.Minute, Fresh: true})
	clk.add(time.Minute)
	w.checkTimers(context.Background())
	if registered(w) != "p" {
		t.Fatal("unconfirmed close dropped the registration")
	}
	pc.mu.Lock()
	pc.err = nil
	pc.mu.Unlock()
	w.checkTimers(context.Background())
	if pc.list() != "max-open p,max-open p" || registered(w) != "" {
		t.Fatalf("closes %q, registered %q", pc.list(), registered(w))
	}
}

func TestIdleCloses(t *testing.T) {
	w, clk, idle, pc, _, _ := newTimerWatcher(t)
	_ = w.Register(Registration{Place: "p", IdleClose: 15 * time.Minute, Fresh: true})
	_ = w.Register(Registration{Place: "q", IdleClose: 30 * time.Minute, Fresh: true})
	// Idle longer than the open time: input before the open does not count.
	idle.set(time.Hour, nil)
	clk.add(10 * time.Minute)
	w.checkTimers(context.Background())
	if pc.list() != "" {
		t.Fatalf("closed by idle before the open: %s", pc.list())
	}
	clk.add(10 * time.Minute)
	idle.set(14*time.Minute, nil)
	w.checkTimers(context.Background())
	if pc.list() != "" {
		t.Fatalf("closed early: %s", pc.list())
	}
	idle.set(15*time.Minute, nil)
	w.checkTimers(context.Background())
	if pc.list() != "idle-close p" || registered(w) != "q" {
		t.Fatalf("closes %q, registered %q", pc.list(), registered(w))
	}
}

func TestIdleUnavailableWarnsOnce(t *testing.T) {
	w, clk, idle, pc, _, j := newTimerWatcher(t)
	var log strings.Builder
	w.Log = &log
	idle.set(0, errors.New("no IdleMonitor"))
	_ = w.Register(Registration{Place: "p", IdleClose: time.Minute, MaxOpen: time.Hour, Fresh: true})
	_ = w.Register(Registration{Place: "q", IdleClose: time.Minute, Fresh: true})
	for i := 0; i < 3; i++ {
		clk.add(10 * time.Minute)
		w.checkTimers(context.Background())
	}
	if pc.list() != "" {
		t.Fatalf("closed without idle time: %s", pc.list())
	}
	n := 0
	for _, e := range j.Entries {
		if e.Event == journal.IdleMissing {
			n++
		}
	}
	if n != 2 || strings.Count(log.String(), "WARNING") != 2 {
		t.Fatalf("warnings: journal %d, log %q", n, log.String())
	}
	// max_open still works.
	clk.add(30 * time.Minute)
	w.checkTimers(context.Background())
	if pc.list() != "max-open p" {
		t.Fatalf("closes %q", pc.list())
	}
}

func TestIdleNilSourceWarns(t *testing.T) {
	w, clk, _, pc, _, j := newTimerWatcher(t)
	w.Idle = nil
	_ = w.Register(Registration{Place: "p", IdleClose: time.Minute, Fresh: true})
	clk.add(time.Hour)
	w.checkTimers(context.Background())
	if pc.list() != "" || len(j.Entries) != 1 || j.Entries[0].Event != journal.IdleMissing {
		t.Fatalf("closes %q, journal %v", pc.list(), j.Events())
	}
}

func TestTimerWithoutClosePlaceClosesAll(t *testing.T) {
	w, clk, _, _, all, _ := newTimerWatcher(t)
	w.ClosePlace = nil
	_ = w.Register(Registration{Place: "p", MaxOpen: time.Minute, Fresh: true})
	clk.add(time.Minute)
	w.checkTimers(context.Background())
	if !all.has("max-open p") {
		t.Fatal("no close")
	}
}

// TestTimerLoop: the main loop checks timers every TimerInterval.
func TestTimerLoop(t *testing.T) {
	pres := &fakePresence{present: true}
	c := &closes{}
	w, _ := newWatcher(pres, c)
	pc := &placeCloses{above: map[string][]string{}}
	w.ClosePlace = pc.fn
	w.TimerInterval = 10 * time.Millisecond
	cancel, _ := run(t, w)
	defer cancel()
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	if err := w.Register(Registration{Place: "p", MaxOpen: time.Millisecond, Fresh: true}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "timer close", func() bool { return pc.list() == "max-open p" })
}
