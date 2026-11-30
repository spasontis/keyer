// Package watch is the key removal watcher. Removal of any device from the
// USB ID list closes all vaults. FAILED counts as LOCKED: a poll error, a
// device event error and a main loop stall longer than the watchdog timeout
// also close everything; poll errors close after PollErrors in a row.
package watch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/journal"
)

// Presence polls whether at least one listed key is inserted.
// Linux: /sys/bus/usb/devices, macOS: ioreg, Windows: SetupAPI.
type Presence interface {
	Present(ctx context.Context, ids []config.USBID) (bool, error)
}

// Counter polls the number of inserted listed keys. Without device events
// (macOS) removal of one of two inserted keys is otherwise invisible:
// Present stays true. The watcher closes everything when the count drops
// between polls.
type Counter interface {
	Count(ctx context.Context, ids []config.USBID) (int, error)
}

// Event is a device event.
type Event struct {
	Removed bool
	ID      config.USBID
}

// Notifier delivers insert and remove events: netlink uevent on Linux,
// CM_Register_Notification on Windows; none on macOS in v0. Run sends events
// until ctx is canceled; returning an error means FAILED.
type Notifier interface {
	Run(ctx context.Context, ids []config.USBID, out chan<- Event) error
}

// Pinger sends service notifications to the OS: READY=1 and WATCHDOG=1 for systemd.
type Pinger interface {
	Ready() error
	Ping() error
}

// CloseFunc closes all vaults. The call is idempotent. An error wrapping
// ErrUnconfirmed means at least one vault did not confirm close or the places
// were not read: while no key is present, the watcher retries the close.
type CloseFunc func(ctx context.Context, reason string) error

// PlaceCloseFunc closes one place and every open place above its level,
// for a max_open or idle_close timer. It returns the places of the plan;
// an error wrapping ErrUnconfirmed keeps the registrations, and the next
// timer check closes again.
type PlaceCloseFunc func(ctx context.Context, place, reason string) ([]string, error)

// Registration is an open place registered by keyer open, with the timers
// from its settings.
type Registration struct {
	Place string
	// MaxOpen closes the place after it has been open this long; 0 is off.
	MaxOpen time.Duration
	// IdleClose closes the place after this much user input idle time; 0 is off.
	IdleClose time.Duration
	// Fresh means the vault was mounted by this open: the open time
	// restarts. Otherwise a registered place keeps its open time.
	Fresh bool
}

// reg is a registered place.
type reg struct {
	Registration
	opened time.Time
	// idleWarned: the WARNING about missing idle time was printed and journaled.
	idleWarned bool
}

// Watcher errors.
var (
	ErrNotImplemented = errors.New("not implemented on this OS")
	ErrWatchdog       = errors.New("watchdog: main loop stalled")
	ErrNotArmed       = errors.New("watcher not armed: no key or poll failing")
	// ErrUnconfirmed reports that close was not confirmed (FAILED).
	ErrUnconfirmed = errors.New("close not confirmed")
)

// Status is the state for keyer status and keyer open.
type Status struct {
	Healthy    bool
	KeyPresent bool
	Registered []string
	LastPoll   time.Time
	// CloseFailed reports that the last close was not confirmed and retries are running.
	CloseFailed bool
}

// Armed reports whether open is allowed.
func (s Status) Armed() bool { return s.Healthy && s.KeyPresent }

// Watcher is the main loop.
type Watcher struct {
	Presence Presence
	Notifier Notifier // may be nil
	Pinger   Pinger   // may be nil
	IDs      []config.USBID
	Close    CloseFunc
	// ClosePlace closes a place on a timer; nil means Close (everything).
	ClosePlace PlaceCloseFunc
	// Idle is the user input idle time; nil means unavailable.
	Idle    IdleSource
	Journal journal.Writer
	Log     io.Writer

	Interval    time.Duration // poll, 1 s
	Watchdog    time.Duration // loop stall, 5 s
	PollTimeout time.Duration // single poll timeout, 2 s
	// PollErrors is the number of failed polls in a row that closes
	// everything while no place is registered, 3. A single slow ioreg (over
	// 2 s after sleep or under load) is not a removed key: until the limit
	// the watcher is not armed (open is refused) and only the SSH sockets of
	// machine.json stay open. With a place registered the first failed poll
	// closes everything: FAILED counts as LOCKED for vaults. A successful
	// poll that sees no key closes at once, whatever errors preceded it.
	PollErrors int
	// CloseTimeout bounds one close, 120 s. The close sequence gives each
	// vault its own timeout (closer.MaxDuration: 45 s for one vault, 65 s
	// for two in one level, 115 s for three levels with one vault each), so
	// the bound exceeds its estimate for three vaults. For this
	// time the internal watchdog is extended and WATCHDOG=1 heartbeats are sent.
	CloseTimeout time.Duration
	// TimerInterval is the max_open and idle_close check, 30 s: a timer
	// fires at most this late.
	TimerInterval time.Duration
	// RetryInterval is the first retry of an unconfirmed close, 5 s;
	// each next one doubles, capped at RetryMax (60 s).
	RetryInterval time.Duration
	RetryMax      time.Duration
	Now           func() time.Time

	mu         sync.Mutex
	healthy    bool
	present    bool
	registered map[string]*reg
	lastPoll   time.Time
	count      int // key count of the previous poll (Counter)
	pollErrs   int // failed polls in a row

	// Unconfirmed close: retry no earlier than retryAt.
	pending    bool
	retryAt    time.Time
	retryDelay time.Duration

	beatMu       sync.Mutex
	lastBeat     time.Time
	closingUntil time.Time

	closeMu sync.Mutex
}

func (w *Watcher) defaults() {
	if w.Interval == 0 {
		w.Interval = time.Second
	}
	if w.Watchdog == 0 {
		w.Watchdog = 5 * time.Second
	}
	if w.PollTimeout == 0 {
		w.PollTimeout = 2 * time.Second
	}
	if w.PollErrors == 0 {
		w.PollErrors = 3
	}
	if w.CloseTimeout == 0 {
		w.CloseTimeout = 120 * time.Second
	}
	if w.TimerInterval == 0 {
		w.TimerInterval = 30 * time.Second
	}
	if w.RetryInterval == 0 {
		w.RetryInterval = 5 * time.Second
	}
	if w.RetryMax == 0 {
		w.RetryMax = 60 * time.Second
	}
	if w.Now == nil {
		w.Now = time.Now
	}
	if w.Journal == nil {
		w.Journal = journal.Discard{}
	}
	if len(w.IDs) == 0 {
		w.IDs = append([]config.USBID(nil), config.DefaultUSBIDs...)
	}
	w.mu.Lock()
	if w.registered == nil {
		w.registered = map[string]*reg{}
	}
	w.mu.Unlock()
}

func (w *Watcher) logf(format string, a ...any) {
	if w.Log != nil {
		fmt.Fprintf(w.Log, format+"\n", a...)
	}
}

// Status returns the current state.
func (w *Watcher) Status() Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	var reg []string
	for p := range w.registered {
		reg = append(reg, p)
	}
	sort.Strings(reg)
	return Status{Healthy: w.healthy, KeyPresent: w.present, Registered: reg, LastPoll: w.lastPoll, CloseFailed: w.pending}
}

// Register records an open place. It refuses when no key is present or the
// poll is failing: keyer open then closes the vault. The open time is the
// watcher time of a fresh registration; a repeated registration of an
// already open vault updates the timers and keeps the open time.
func (w *Watcher) Register(r Registration) error {
	if r.MaxOpen < 0 || r.IdleClose < 0 {
		return errors.New("negative timer")
	}
	now := w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.healthy || !w.present {
		return ErrNotArmed
	}
	if w.registered == nil {
		w.registered = map[string]*reg{}
	}
	old, ok := w.registered[r.Place]
	if ok && !r.Fresh {
		old.MaxOpen, old.IdleClose = r.MaxOpen, r.IdleClose
		return nil
	}
	w.registered[r.Place] = &reg{Registration: r, opened: now}
	return nil
}

func (w *Watcher) now() time.Time {
	if w.Now == nil {
		return time.Now()
	}
	return w.Now()
}

func (w *Watcher) beat() {
	w.beatMu.Lock()
	w.lastBeat = w.Now()
	w.beatMu.Unlock()
}

func (w *Watcher) extend(d time.Duration) {
	w.beatMu.Lock()
	w.closingUntil = w.Now().Add(d)
	w.beatMu.Unlock()
}

func (w *Watcher) stale() bool {
	w.beatMu.Lock()
	defer w.beatMu.Unlock()
	now := w.Now()
	return now.Sub(w.lastBeat) > w.Watchdog && now.After(w.closingUntil)
}

// closeAll closes everything and clears registrations. The loop deadline is
// extended for the close, and service heartbeats are sent to the OS: systemd
// with WatchdogSec does not kill the watcher mid-sequence. An unconfirmed
// close schedules a retry: while no key is present, the poll closes again (retryDue).
func (w *Watcher) closeAll(reason string) {
	w.closeMu.Lock()
	defer w.closeMu.Unlock()
	ctx, done := w.closing()
	defer done()
	w.mu.Lock()
	w.registered = map[string]*reg{}
	w.mu.Unlock()
	var err error
	if w.Close == nil {
		err = fmt.Errorf("%w: close not configured", ErrUnconfirmed)
	} else {
		err = w.Close(ctx, reason)
	}
	if err != nil {
		w.logf("error: close (%s): %v", reason, err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil && errors.Is(err, ErrUnconfirmed) {
		if !w.pending || w.retryDelay == 0 {
			w.retryDelay = w.RetryInterval
		} else if w.retryDelay *= 2; w.retryDelay > w.RetryMax {
			w.retryDelay = w.RetryMax
		}
		w.pending = true
		w.retryAt = w.Now().Add(w.retryDelay)
		return
	}
	w.pending, w.retryDelay = false, 0
}

// closing extends the loop deadline, sends service heartbeats and returns
// the close context; done ends both. The caller holds closeMu.
func (w *Watcher) closing() (context.Context, func()) {
	w.extend(w.CloseTimeout + w.Watchdog)
	stopPings := w.pingWhileClosing()
	ctx, cancel := context.WithTimeout(context.Background(), w.CloseTimeout)
	return ctx, func() { cancel(); stopPings(); w.beat() }
}

// closeTimed closes one place and the places above its level for a timer.
// Without ClosePlace everything is closed. Registrations of the closed
// places are dropped unless the close was not confirmed: then the next
// check closes again.
func (w *Watcher) closeTimed(place, kind string) {
	reason := kind + " " + place
	_ = w.Journal.Write(journal.Entry{Event: journal.CloseTimer, Place: place, Detail: kind})
	if w.ClosePlace == nil {
		w.closeAll(reason)
		return
	}
	w.closeMu.Lock()
	defer w.closeMu.Unlock()
	start := w.now()
	ctx, done := w.closing()
	names, err := w.ClosePlace(ctx, place, reason)
	done()
	if err != nil {
		w.logf("error: close (%s): %v", reason, err)
		if errors.Is(err, ErrUnconfirmed) {
			return
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, n := range append(names, place) {
		// A fresh open during the close keeps its registration.
		if r, ok := w.registered[n]; ok && !r.opened.After(start) {
			delete(w.registered, n)
		}
	}
}

// Timer kinds, also the journal detail of close-timer.
const (
	TimerMaxOpen   = "max-open"
	TimerIdleClose = "idle-close"
)

// checkTimers closes the places whose max_open or idle_close has passed.
// Idle time is read once per check, only when some place has idle_close.
// Without idle time idle_close does nothing; a WARNING is printed and
// journaled once per registration, and max_open still works.
func (w *Watcher) checkTimers(ctx context.Context) {
	w.mu.Lock()
	needIdle := false
	for _, r := range w.registered {
		needIdle = needIdle || r.IdleClose > 0
	}
	w.mu.Unlock()
	var idle time.Duration
	var idleErr error
	if needIdle {
		if w.Idle == nil {
			idleErr = ErrNotImplemented
		} else {
			ictx, cancel := context.WithTimeout(ctx, w.PollTimeout)
			idle, idleErr = w.Idle.Idle(ictx)
			cancel()
		}
	}
	if ctx.Err() != nil {
		return
	}
	now := w.now()
	type due struct{ place, kind string }
	var dues []due
	var warn []string
	w.mu.Lock()
	names := make([]string, 0, len(w.registered))
	for n := range w.registered {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		r := w.registered[n]
		open := now.Sub(r.opened)
		if r.MaxOpen > 0 && open >= r.MaxOpen {
			dues = append(dues, due{n, TimerMaxOpen})
			continue
		}
		if r.IdleClose == 0 {
			continue
		}
		if idleErr != nil {
			if !r.idleWarned {
				r.idleWarned = true
				warn = append(warn, n)
			}
			continue
		}
		// Input before the open does not count: the open itself is input.
		if min(idle, open) >= r.IdleClose {
			dues = append(dues, due{n, TimerIdleClose})
		}
	}
	w.mu.Unlock()
	for _, n := range warn {
		w.logf("WARNING: %s: user idle time unavailable, idle_close is off: %v", n, idleErr)
		_ = w.Journal.Write(journal.Entry{Event: journal.IdleMissing, Place: n, Result: journal.ResultError, Detail: idleErr.Error()})
	}
	for _, d := range dues {
		// An earlier close in this check may have closed it by cascade.
		w.mu.Lock()
		_, still := w.registered[d.place]
		w.mu.Unlock()
		if still {
			w.closeTimed(d.place, d.kind)
		}
	}
}

// pingWhileClosing sends WATCHDOG=1 every Interval while the close runs, but
// no longer than the extended deadline: systemd still kills a hung close.
func (w *Watcher) pingWhileClosing() func() {
	if w.Pinger == nil {
		return func() {}
	}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(w.Interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				w.beatMu.Lock()
				ok := w.Now().Before(w.closingUntil)
				w.beatMu.Unlock()
				if !ok {
					return
				}
				if err := w.Pinger.Ping(); err != nil {
					w.logf("error: service heartbeat: %v", err)
				}
			}
		}
	}()
	return func() { close(done); <-finished }
}

// retryDue reports that close is unconfirmed and the retry time has come.
func (w *Watcher) retryDue() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pending && !w.Now().Before(w.retryAt)
}

func (w *Watcher) hasRegistered() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.registered) > 0
}

// Run loops until ctx is canceled. Everything is closed on start and on exit:
// the state before start is unknown, and no vault may stay open without a watcher.
func (w *Watcher) Run(ctx context.Context) error {
	w.defaults()
	if w.Presence == nil {
		w.closeAll("watch-start: no poll")
		return fmt.Errorf("key poll: %w", ErrNotImplemented)
	}
	_ = w.Journal.Write(journal.Entry{Event: journal.WatchStart})
	w.closeAll("watch-start")
	w.beat()
	if w.Pinger != nil {
		if err := w.Pinger.Ready(); err != nil {
			w.logf("error: service notification: %v", err)
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events := make(chan Event, 16)
	notifyErr := make(chan error, 1)
	if w.Notifier != nil {
		go func() { notifyErr <- w.Notifier.Run(ctx, w.IDs, events) }()
	}
	loopDone := make(chan error, 1)
	go func() { loopDone <- w.loop(ctx, events, notifyErr) }()

	dog := time.NewTicker(w.Interval)
	defer dog.Stop()
	for {
		select {
		case err := <-loopDone:
			w.closeAll("watch-stop")
			_ = w.Journal.Write(journal.Entry{Event: journal.WatchStop, Detail: errText(err)})
			return err
		case <-dog.C:
			if w.stale() {
				_ = w.Journal.Write(journal.Entry{Event: journal.Watchdog, Result: journal.ResultError})
				cancel()
				// A hung loop may hold closeMu: the close bypasses it.
				ctx2, c2 := context.WithTimeout(context.Background(), w.CloseTimeout)
				if w.Close != nil {
					_ = w.Close(ctx2, "watchdog")
				}
				c2()
				return ErrWatchdog
			}
		}
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (w *Watcher) loop(ctx context.Context, events <-chan Event, notifyErr <-chan error) error {
	tick := time.NewTicker(w.Interval)
	defer tick.Stop()
	timers := time.NewTicker(w.TimerInterval)
	defer timers.Stop()
	w.poll(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev := <-events:
			if ev.Removed && w.listed(ev.ID) {
				_ = w.Journal.Write(journal.Entry{Event: journal.KeyRemoved, Detail: ev.ID.String()})
				w.mu.Lock()
				w.present = false
				w.mu.Unlock()
				w.closeAll("key-removed " + ev.ID.String())
			}
			w.beat()
		case err := <-notifyErr:
			if ctx.Err() != nil {
				return nil
			}
			if err == nil {
				err = errors.New("device events stopped")
			}
			w.setHealth(false)
			_ = w.Journal.Write(journal.Entry{Event: journal.KeyRemoved, Result: journal.ResultError, Detail: "events: " + err.Error()})
			w.closeAll("notify-error")
			return fmt.Errorf("device events: %w", err)
		case <-tick.C:
			w.poll(ctx)
		case <-timers.C:
			if w.hasRegistered() {
				w.checkTimers(ctx)
			}
			w.beat()
		}
	}
}

func (w *Watcher) listed(id config.USBID) bool {
	for _, x := range w.IDs {
		if x == id {
			return true
		}
	}
	return false
}

func (w *Watcher) setHealth(h bool) {
	w.mu.Lock()
	w.healthy = h
	w.mu.Unlock()
}

// poll runs one poll. A transition to "no key" or to failure closes everything;
// repeating the same state closes again only if there are registrations.
func (w *Watcher) poll(ctx context.Context) {
	pctx, cancel := context.WithTimeout(ctx, w.PollTimeout)
	var present bool
	var err error
	n, counted := 0, false
	if c, ok := w.Presence.(Counter); ok {
		n, err = c.Count(pctx, w.IDs)
		present, counted = n > 0, true
	} else {
		present, err = w.Presence.Present(pctx, w.IDs)
	}
	cancel()
	if ctx.Err() != nil {
		return
	}
	registered := w.hasRegistered()
	w.mu.Lock()
	wasHealthy, wasPresent, wasCount := w.healthy, w.present, w.count
	w.lastPoll = w.Now()
	tolerated := false
	if err != nil {
		w.pollErrs++
		if !registered && w.pollErrs < w.PollErrors {
			// Not armed, but the last known key state is kept: a removal
			// seen by the next successful poll still closes everything.
			w.healthy, tolerated = false, true
		} else {
			w.healthy, w.present, w.count = false, false, 0
		}
	} else {
		w.pollErrs = 0
		w.healthy, w.present = true, present
		if counted {
			w.count = n
		}
	}
	w.mu.Unlock()
	w.beat()
	// The service heartbeat reports a live loop, not the key: without it
	// systemd with WatchdogSec would restart the service while the key is
	// removed or the poll is failing, and each restart would lock the screen
	// and clear ssh-agent again. The vaults are already closed and open is
	// refused (Armed is false).
	if w.Pinger != nil {
		if perr := w.Pinger.Ping(); perr != nil {
			w.logf("error: service heartbeat: %v", perr)
		}
	}

	switch {
	case tolerated:
		w.logf("error: poll %d of %d failed in a row, closing at %d: %v", w.pollErrs, w.PollErrors, w.PollErrors, err)
	case err != nil:
		if wasHealthy || wasPresent || w.hasRegistered() {
			_ = w.Journal.Write(journal.Entry{Event: journal.KeyRemoved, Result: journal.ResultError, Detail: "poll: " + err.Error()})
			w.closeAll("poll-error")
		} else if w.retryDue() {
			w.closeAll("close-retry")
		}
	case !present:
		if wasPresent || w.hasRegistered() {
			_ = w.Journal.Write(journal.Entry{Event: journal.KeyRemoved})
			w.closeAll("key-removed")
		} else if w.retryDue() {
			w.closeAll("close-retry")
		}
	case counted && n < wasCount:
		// Fewer keys, but at least one remains: one of several was removed.
		// The one that opened the vault may be gone. wasCount is 0 after a
		// closing poll error and kept across tolerated ones.
		_ = w.Journal.Write(journal.Entry{Event: journal.KeyRemoved, Detail: fmt.Sprintf("keys %d, previously %d", n, wasCount)})
		w.closeAll("key-removed")
	}
}
