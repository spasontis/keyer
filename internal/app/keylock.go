package app

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/spasontis/keyer/internal/ipc"
)

// The key answers one request at a time: a second request while the first
// waits for a touch fails with a busy or "device not found" error in one of
// them, and two ssh runs to one host without a connection each ask for a
// touch. Every key request of Keyer and every keyer ssh run that will
// authenticate takes one lock per user first, so the requests queue.
//
// The lock is a convenience, not a guard: any process of the user can take
// it or ignore it. A lock that cannot be taken (no directory, an error, a
// wait past keyLockWait) lets the request go on unqueued, as before.
const (
	// keyLockWait bounds the wait for another request: three touch waits
	// of a repeated request fit into it.
	keyLockWait = 2 * time.Minute
	// keyLockPoll is the interval of the non-blocking lock attempts.
	keyLockPoll = 100 * time.Millisecond
	// queueBeat repeats the queued state of a waiting request's card: the
	// watcher ends a request with no update for asks.Expire, and the panel
	// hides a queued card with no change after 45 s.
	queueBeat = 30 * time.Second
)

// keyLock is a held lock; a nil *keyLock holds nothing.
type keyLock struct{ f *os.File }

// lockKey takes the key lock of the user, waiting for another holder up to
// keyLockWait or until ctx ends. nil when not taken.
func (a *App) lockKey(ctx context.Context) *keyLock {
	if a.P == nil {
		return nil
	}
	l, err := a.layout()
	if err != nil {
		return nil
	}
	if err := os.MkdirAll(l.Run, 0o700); err != nil {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(l.Run, "key.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil
	}
	deadline := time.Now().Add(keyLockWait)
	said := false
	var beat time.Time
	for {
		ok, err := tryLockFile(f)
		if err != nil {
			f.Close()
			return nil
		}
		if ok {
			a.endQueue(said)
			return &keyLock{f: f}
		}
		if !said {
			a.say("Waiting for another key request to end")
			said = true
		}
		// The card of a waiting request says so: only the card of the
		// request the key waits for asks for a touch.
		if now := time.Now(); now.Sub(beat) >= queueBeat {
			a.asking.update(ipc.AskQueued, 0)
			beat = now
		}
		if time.Now().After(deadline) {
			f.Close()
			a.endQueue(said)
			return nil
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil
		case <-time.After(keyLockPoll):
		}
	}
}

// endQueue marks the end of a wait in the queue: the card of a request
// that waited turns from queued to pending when the key starts waiting for
// its touch.
func (a *App) endQueue(waited bool) {
	if waited {
		a.asking.update(ipc.AskPending, 0)
	}
}

// release frees the lock; repeated calls do nothing.
func (k *keyLock) release() {
	if k == nil || k.f == nil {
		return
	}
	unlockFile(k.f)
	k.f.Close()
	k.f = nil
}
