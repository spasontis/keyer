// Package asks keeps the touch requests that the request panel shows. It
// lives in the watcher and holds names only: a place, an SSH host, a
// directory. A failure here never touches opening or closing a place.
package asks

import (
	"errors"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/spasontis/keyer/internal/ipc"
)

const (
	// MaxPending bounds the requests kept at once.
	MaxPending = 32
	// MaxText bounds Subject and Source, in bytes.
	MaxText = 96
	// Expire ends a request that got no update for this long: its
	// requester was killed before it could report a result.
	Expire = 2 * time.Minute
	// subBuffer is the per-panel queue; a panel that falls behind is dropped
	// and reconnects.
	subBuffer = 64
)

// Errors.
var (
	ErrFull    = errors.New("too many pending touch requests")
	ErrUnknown = errors.New("unknown touch request")
	ErrState   = errors.New("invalid touch request state")
)

type item struct {
	ask   ipc.Ask
	timer *time.Timer
}

// Broker holds pending requests and the connected panels.
type Broker struct {
	// Expire overrides the expiry (tests); 0 means Expire.
	Expire time.Duration
	// Log, when set, receives every new request and every change of its
	// state, outside the broker lock; the expiry timer calls it from its own
	// goroutine. A repeated update with the
	// same state (a queue heartbeat) is not passed. It must not block for
	// long: the requester waits for the answer.
	Log func(ipc.Ask)

	mu    sync.Mutex
	next  uint64
	items map[uint64]*item
	subs  map[chan ipc.Ask]struct{}
}

func (b *Broker) expire() time.Duration {
	if b.Expire > 0 {
		return b.Expire
	}
	return Expire
}

func (b *Broker) init() {
	if b.items == nil {
		b.items = map[uint64]*item{}
		b.subs = map[chan ipc.Ask]struct{}{}
	}
}

// Clean keeps printable characters and cuts to MaxText bytes on a rune
// boundary: the text goes to a window and a terminal as is.
func Clean(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) {
			continue
		}
		if sb.Len()+len(string(r)) > MaxText {
			break
		}
		sb.WriteRune(r)
	}
	return strings.TrimSpace(sb.String())
}

func final(state string) bool {
	switch state {
	case ipc.AskOK, ipc.AskFailed, ipc.AskTimeout, ipc.AskPIN, ipc.AskExpired:
		return true
	}
	return false
}

// Begin registers a pending request and returns it with its ID and the
// number of connected panels.
func (b *Broker) Begin(a ipc.Ask) (ipc.Ask, int, error) {
	b.mu.Lock()
	b.init()
	if len(b.items) >= MaxPending {
		n := len(b.subs)
		b.mu.Unlock()
		return ipc.Ask{}, n, ErrFull
	}
	b.next++
	a = ipc.Ask{ID: b.next, Subject: Clean(a.Subject), Source: Clean(a.Source), State: ipc.AskPending}
	it := &item{ask: a}
	id := a.ID
	it.timer = time.AfterFunc(b.expire(), func() { b.expireOne(id) })
	b.items[id] = it
	b.publish(a)
	n := len(b.subs)
	b.mu.Unlock()
	b.log(a)
	return a, n, nil
}

// log passes a change to Log; b.mu is not held.
func (b *Broker) log(a ipc.Ask) {
	if b.Log != nil {
		b.Log(a)
	}
}

// Update changes the state of a request. A final state removes it.
func (b *Broker) Update(a ipc.Ask) error {
	if a.State != ipc.AskPending && a.State != ipc.AskQueued && a.State != ipc.AskMiss && !final(a.State) {
		return ErrState
	}
	if a.State == ipc.AskExpired {
		return ErrState
	}
	b.mu.Lock()
	b.init()
	it, ok := b.items[a.ID]
	if !ok {
		b.mu.Unlock()
		return ErrUnknown
	}
	before := it.ask
	it.ask.State = a.State
	it.ask.Left = 0
	if a.State == ipc.AskMiss && a.Left > 0 {
		it.ask.Left = a.Left
	}
	if final(a.State) {
		it.timer.Stop()
		delete(b.items, a.ID)
	} else {
		it.timer.Reset(b.expire())
	}
	b.publish(it.ask)
	after := it.ask
	b.mu.Unlock()
	if after != before {
		b.log(after)
	}
	return nil
}

func (b *Broker) expireOne(id uint64) {
	b.mu.Lock()
	it, ok := b.items[id]
	if !ok {
		b.mu.Unlock()
		return
	}
	delete(b.items, id)
	it.ask.State = ipc.AskExpired
	it.ask.Left = 0
	b.publish(it.ask)
	a := it.ask
	b.mu.Unlock()
	b.log(a)
}

// publish sends a change to every panel; b.mu is held. A full panel queue
// drops that panel.
func (b *Broker) publish(a ipc.Ask) {
	for ch := range b.subs {
		select {
		case ch <- a:
		default:
			delete(b.subs, ch)
			close(ch)
		}
	}
}

// Subscribe returns the pending requests and a channel of later changes.
// The channel is closed by cancel or when the panel falls behind.
func (b *Broker) Subscribe() ([]ipc.Ask, <-chan ipc.Ask, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	snap := make([]ipc.Ask, 0, len(b.items))
	for _, it := range b.items {
		snap = append(snap, it.ask)
	}
	sortByID(snap)
	ch := make(chan ipc.Ask, subBuffer)
	b.subs[ch] = struct{}{}
	cancel := func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if _, ok := b.subs[ch]; ok {
			delete(b.subs, ch)
			close(ch)
		}
	}
	return snap, ch, cancel
}

func sortByID(a []ipc.Ask) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j].ID < a[j-1].ID; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// Followers returns the number of connected panels.
func (b *Broker) Followers() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}
