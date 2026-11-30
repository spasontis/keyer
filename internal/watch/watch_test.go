package watch

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/journal"
)

type fakePresence struct {
	mu      sync.Mutex
	present bool
	err     error
	hang    chan struct{} // non-nil: the poll hangs until closed
}

func (f *fakePresence) set(p bool, err error) {
	f.mu.Lock()
	f.present, f.err = p, err
	f.mu.Unlock()
}

func (f *fakePresence) Present(ctx context.Context, _ []config.USBID) (bool, error) {
	f.mu.Lock()
	h, p, err := f.hang, f.present, f.err
	f.mu.Unlock()
	if h != nil {
		<-h // hang ignoring ctx
	}
	return p, err
}

type closes struct {
	mu      sync.Mutex
	reasons []string
	n       atomic.Int32
}

func (c *closes) fn(_ context.Context, reason string) error {
	c.mu.Lock()
	c.reasons = append(c.reasons, reason)
	c.mu.Unlock()
	c.n.Add(1)
	return nil
}

func (c *closes) has(r string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range c.reasons {
		if x == r {
			return true
		}
	}
	return false
}

func newWatcher(p Presence, c *closes) (*Watcher, *journal.Memory) {
	j := &journal.Memory{}
	return &Watcher{
		Presence: p, Close: c.fn, Journal: j,
		Interval: 10 * time.Millisecond, Watchdog: 200 * time.Millisecond,
		PollTimeout: 50 * time.Millisecond, CloseTimeout: 100 * time.Millisecond,
	}, j
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", what)
}

func run(t *testing.T, w *Watcher) (context.CancelFunc, chan error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return cancel, done
}

func TestStartCloses(t *testing.T) {
	p := &fakePresence{present: true}
	c := &closes{}
	w, j := newWatcher(p, c)
	run(t, w)
	eventually(t, "close on start", func() bool { return c.has("watch-start") })
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	if j.Events()[0] != journal.WatchStart {
		t.Fatalf("journal %v", j.Events())
	}
}

func TestRemovalCloses(t *testing.T) {
	p := &fakePresence{present: true}
	c := &closes{}
	w, _ := newWatcher(p, c)
	run(t, w)
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	if err := w.Register(Registration{Place: "sessions"}); err != nil {
		t.Fatal(err)
	}
	p.set(false, nil)
	eventually(t, "close on removal", func() bool { return c.has("key-removed") })
	if len(w.Status().Registered) != 0 {
		t.Fatal("registrations not cleared")
	}
	if err := w.Register(Registration{Place: "sessions"}); !errors.Is(err, ErrNotArmed) {
		t.Fatalf("registration without key: %v", err)
	}
	// A repeated "no key" state without registrations does not close again every second.
	n := c.n.Load()
	time.Sleep(100 * time.Millisecond)
	if c.n.Load() != n {
		t.Fatal("repeated closes without registrations")
	}
}

func TestPollErrorCloses(t *testing.T) {
	p := &fakePresence{present: true}
	c := &closes{}
	w, _ := newWatcher(p, c)
	w.PollErrors = 1
	run(t, w)
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	p.set(true, errors.New("sysfs not readable"))
	eventually(t, "close on poll error", func() bool { return c.has("poll-error") })
	if w.Status().Armed() {
		t.Fatal("watcher armed while poll failing")
	}
}

func TestWatchdogOnHang(t *testing.T) {
	p := &fakePresence{present: true}
	c := &closes{}
	w, j := newWatcher(p, c)
	_, done := run(t, w)
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	hang := make(chan struct{})
	p.mu.Lock()
	p.hang = hang
	p.mu.Unlock()
	defer close(hang)
	select {
	case err := <-done:
		if !errors.Is(err, ErrWatchdog) {
			t.Fatalf("returned %v", err)
		}
		done <- err
	case <-time.After(3 * time.Second):
		t.Fatal("watchdog did not fire")
	}
	if !c.has("watchdog") {
		t.Fatal("no close on watchdog")
	}
	found := false
	for _, e := range j.Events() {
		found = found || e == journal.Watchdog
	}
	if !found {
		t.Fatal("no watchdog entry")
	}
}

type fakeNotifier struct {
	ev  chan Event
	err chan error
}

func (f *fakeNotifier) Run(ctx context.Context, _ []config.USBID, out chan<- Event) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-f.ev:
			out <- e
		case err := <-f.err:
			return err
		}
	}
}

// Without IDs the watcher uses config.DefaultUSBIDs.
func TestEventCloses(t *testing.T) {
	p := &fakePresence{present: true}
	c := &closes{}
	w, _ := newWatcher(p, c)
	w.Interval = time.Hour // events only
	w.Watchdog = time.Hour
	n := &fakeNotifier{ev: make(chan Event), err: make(chan error)}
	w.Notifier = n
	run(t, w)
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	n.ev <- Event{Removed: true, ID: config.USBID{VID: 0x1234, PID: 1}}
	time.Sleep(20 * time.Millisecond)
	if c.n.Load() != 1 {
		t.Fatal("foreign device closed the vaults")
	}
	n.ev <- Event{Removed: true, ID: config.USBID{VID: 0x1050, PID: 0x0406}}
	eventually(t, "close on event", func() bool { return c.has("key-removed 1050:0406") })
}

// A custom device list replaces the default one: removal of any listed
// device closes everything, a device only in the default list is ignored.
func TestEventClosesCustomList(t *testing.T) {
	custom := []config.USBID{{VID: 0x20a0, PID: 0x42b1}, {VID: 0x1050, PID: 0x0407}}
	for _, removed := range custom {
		p := &fakePresence{present: true}
		c := &closes{}
		w, _ := newWatcher(p, c)
		w.IDs = append([]config.USBID(nil), custom...)
		w.Interval = time.Hour
		w.Watchdog = time.Hour
		n := &fakeNotifier{ev: make(chan Event), err: make(chan error)}
		w.Notifier = n
		run(t, w)
		eventually(t, "armed", func() bool { return w.Status().Armed() })
		n.ev <- Event{Removed: true, ID: config.USBID{VID: 0x1050, PID: 0x0406}}
		time.Sleep(20 * time.Millisecond)
		if c.n.Load() != 1 {
			t.Fatalf("%v: device outside the custom list closed the vaults", removed)
		}
		n.ev <- Event{Removed: true, ID: removed}
		eventually(t, "close on event", func() bool { return c.has("key-removed " + removed.String()) })
	}
}

func TestNotifierErrorCloses(t *testing.T) {
	p := &fakePresence{present: true}
	c := &closes{}
	w, _ := newWatcher(p, c)
	n := &fakeNotifier{ev: make(chan Event), err: make(chan error, 1)}
	w.Notifier = n
	_, done := run(t, w)
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	n.err <- errors.New("netlink socket closed")
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("event error not returned")
		}
		done <- err
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not exit")
	}
	if !c.has("notify-error") {
		t.Fatal("no close on event error")
	}
}

func TestStopCloses(t *testing.T) {
	p := &fakePresence{present: true}
	c := &closes{}
	w, _ := newWatcher(p, c)
	cancel, done := run(t, w)
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	cancel()
	err := <-done
	done <- err
	if err != nil || !c.has("watch-stop") {
		t.Fatalf("stop: %v, closes %v", err, c.reasons)
	}
}

func TestNoPresence(t *testing.T) {
	c := &closes{}
	w := &Watcher{Close: c.fn}
	if err := w.Run(context.Background()); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("no poll: %v", err)
	}
	if c.n.Load() != 1 {
		t.Fatal("not closed without poll")
	}
}

type countPinger struct{ ready, pings atomic.Int32 }

func (c *countPinger) Ready() error { c.ready.Add(1); return nil }
func (c *countPinger) Ping() error  { c.pings.Add(1); return nil }

// Service heartbeats continue without a key and while the poll is failing:
// otherwise the systemd watchdog restarts the service in a loop.
func TestPingWithoutKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{{"key removed", nil}, {"poll failing", errors.New("sysfs not readable")}} {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakePresence{present: false, err: tc.err}
			c := &closes{}
			w, _ := newWatcher(p, c)
			pg := &countPinger{}
			w.Pinger = pg
			run(t, w)
			eventually(t, "service ready", func() bool { return pg.ready.Load() == 1 })
			eventually(t, "heartbeats without key", func() bool { return pg.pings.Load() >= 5 })
			if w.Status().Armed() {
				t.Fatal("watcher armed without key")
			}
		})
	}
}

// Close not confirmed: while no key is present, the watcher retries it with
// a growing delay; after confirmation the retries stop.
func TestUnconfirmedCloseRetried(t *testing.T) {
	p := &fakePresence{present: true}
	var mu sync.Mutex
	var reasons []string
	fail := 3
	w, _ := newWatcher(p, &closes{})
	w.RetryInterval, w.RetryMax = 20*time.Millisecond, 40*time.Millisecond
	w.Close = func(_ context.Context, reason string) error {
		mu.Lock()
		defer mu.Unlock()
		reasons = append(reasons, reason)
		if reason == "watch-start" {
			return nil
		}
		if fail > 0 {
			fail--
			return errors.Join(errors.New("vault a"), ErrUnconfirmed)
		}
		return nil
	}
	cancel, _ := run(t, w)
	defer cancel()
	eventually(t, "key visible", func() bool { return w.Status().KeyPresent })
	p.set(false, nil)
	count := func(r string) int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, x := range reasons {
			if x == r {
				n++
			}
		}
		return n
	}
	eventually(t, "three retries", func() bool { return count("close-retry") >= 3 })
	eventually(t, "close confirmed", func() bool { return !w.Status().CloseFailed })
	n := count("close-retry")
	time.Sleep(150 * time.Millisecond)
	if count("close-retry") != n {
		t.Fatalf("retries after confirmed close: %v", reasons)
	}
	if count("key-removed") != 1 {
		t.Fatalf("close on removal: %v", reasons)
	}
}

// A close error without ErrUnconfirmed (for example, screen not locked)
// causes no retries: the vaults are closed.
func TestConfirmedCloseErrorNotRetried(t *testing.T) {
	p := &fakePresence{present: true}
	c := &closes{}
	w, _ := newWatcher(p, c)
	w.RetryInterval = 10 * time.Millisecond
	w.Close = func(ctx context.Context, reason string) error {
		c.fn(ctx, reason)
		return errors.New("screen not locked")
	}
	cancel, _ := run(t, w)
	defer cancel()
	eventually(t, "key visible", func() bool { return w.Status().KeyPresent })
	p.set(false, nil)
	eventually(t, "close", func() bool { return c.has("key-removed") })
	time.Sleep(100 * time.Millisecond)
	if c.has("close-retry") || w.Status().CloseFailed {
		t.Fatal("retry after confirmed close")
	}
}

type countPresence struct {
	mu sync.Mutex
	n  int
}

func (c *countPresence) set(n int) { c.mu.Lock(); c.n = n; c.mu.Unlock() }
func (c *countPresence) Present(ctx context.Context, ids []config.USBID) (bool, error) {
	n, err := c.Count(ctx, ids)
	return n > 0, err
}
func (c *countPresence) Count(context.Context, []config.USBID) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n, nil
}

// Without events (macOS): one of two keys is removed and everything closes,
// although the second key remains.
func TestCountDecreaseCloses(t *testing.T) {
	p := &countPresence{n: 2}
	c := &closes{}
	w, j := newWatcher(p, c)
	cancel, _ := run(t, w)
	defer cancel()
	eventually(t, "keys visible", func() bool { return w.Status().KeyPresent })
	time.Sleep(30 * time.Millisecond)
	if c.has("key-removed") {
		t.Fatal("close without removal")
	}
	p.set(3)
	time.Sleep(30 * time.Millisecond)
	if c.has("key-removed") {
		t.Fatal("close on key insertion")
	}
	p.set(1)
	eventually(t, "close on key count drop", func() bool { return c.has("key-removed") })
	if !w.Status().KeyPresent {
		t.Fatal("remaining key not visible")
	}
	found := false
	for _, e := range j.Entries {
		if e.Event == journal.KeyRemoved && e.Detail == "keys 1, previously 3" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no key count drop entry: %+v", j.Entries)
	}
}

// During a long close, WATCHDOG=1 heartbeats are sent to the service: the
// poll is stalled meanwhile.
func TestPingsDuringLongClose(t *testing.T) {
	p := &fakePresence{present: true}
	pg := &countPinger{}
	w, _ := newWatcher(p, &closes{})
	w.Pinger = pg
	w.CloseTimeout = time.Second
	var during atomic.Int32
	w.Close = func(_ context.Context, reason string) error {
		if reason != "key-removed" {
			return nil
		}
		start := pg.pings.Load()
		time.Sleep(300 * time.Millisecond)
		during.Store(pg.pings.Load() - start)
		return nil
	}
	cancel, _ := run(t, w)
	defer cancel()
	eventually(t, "key visible", func() bool { return w.Status().KeyPresent })
	p.set(false, nil)
	eventually(t, "close finished", func() bool { return during.Load() != 0 })
	if n := during.Load(); n < 5 {
		t.Fatalf("heartbeats during 300 ms close: %d", n)
	}
}

// scriptPresence answers a scripted sequence of polls, then repeats the last.
type scriptPresence struct {
	mu    sync.Mutex
	steps []countStep
	i     int
}

type countStep struct {
	n   int
	err error
}

func (c *scriptPresence) Present(ctx context.Context, ids []config.USBID) (bool, error) {
	n, err := c.Count(ctx, ids)
	return n > 0, err
}

func (c *scriptPresence) Count(context.Context, []config.USBID) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.steps[c.i]
	if c.i < len(c.steps)-1 {
		c.i++
	}
	return s.n, s.err
}

func (c *scriptPresence) done() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.i == len(c.steps)-1
}

var errSlow = errors.New("ioreg: context deadline exceeded")

// Guard: one slow poll (13:46 and 14:21 on 30.11.2026, ioreg over 2 s) locked
// the screen and cleared the agent although the key never left.
func TestSinglePollErrorTolerated(t *testing.T) {
	p := &scriptPresence{steps: []countStep{{1, nil}, {1, nil}, {0, errSlow}, {0, errSlow}, {1, nil}}}
	c := &closes{}
	w, _ := newWatcher(p, c)
	run(t, w)
	eventually(t, "script done", p.done)
	time.Sleep(50 * time.Millisecond)
	if c.has("poll-error") || c.has("key-removed") {
		t.Fatalf("tolerated poll errors closed: %v", c.reasons)
	}
	eventually(t, "armed again", func() bool { return w.Status().Armed() })
}

func TestPollErrorsInARowClose(t *testing.T) {
	p := &scriptPresence{steps: []countStep{{1, nil}, {1, nil}, {0, errSlow}}}
	c := &closes{}
	w, _ := newWatcher(p, c)
	run(t, w)
	eventually(t, "close after errors in a row", func() bool { return c.has("poll-error") })
}

// A key removed while polls were failing closes on the first successful
// poll, even with no vault registered (only SSH sockets to close).
func TestRemovalAfterToleratedErrorCloses(t *testing.T) {
	p := &scriptPresence{steps: []countStep{{1, nil}, {1, nil}, {0, errSlow}, {0, nil}}}
	c := &closes{}
	w, _ := newWatcher(p, c)
	run(t, w)
	eventually(t, "close on removal", func() bool { return c.has("key-removed") })
}

func TestCountDropAfterToleratedErrorCloses(t *testing.T) {
	p := &scriptPresence{steps: []countStep{{2, nil}, {2, nil}, {0, errSlow}, {1, nil}}}
	c := &closes{}
	w, _ := newWatcher(p, c)
	run(t, w)
	eventually(t, "close on count drop", func() bool { return c.has("key-removed") })
}

// With a vault registered a poll error closes at once: FAILED counts as
// LOCKED for vaults.
func TestPollErrorWithPlaceClosesAtOnce(t *testing.T) {
	p := &fakePresence{present: true}
	c := &closes{}
	w, _ := newWatcher(p, c)
	w.PollErrors = 1000
	run(t, w)
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	if err := w.Register(Registration{Place: "sessions"}); err != nil {
		t.Fatal(err)
	}
	p.set(true, errors.New("ioreg slow"))
	eventually(t, "close on first poll error", func() bool { return c.has("poll-error") })
}
