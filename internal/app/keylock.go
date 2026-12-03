package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spasontis/keyer/internal/config"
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

// errLockWait means another holder kept a lock past the wait.
var errLockWait = errors.New("lock wait ended")

// waitLock takes the exclusive lock of the file at path in dir, polling
// every keyLockPoll while another holder has it, up to wait or until ctx
// ends. waiting runs before each poll that found the lock held, first the
// first time. waited reports that the lock was held by another at least
// once.
func waitLock(ctx context.Context, dir, name string, wait time.Duration, waiting func(first bool)) (f *os.File, waited bool, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	f, err = os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false, err
	}
	deadline := time.Now().Add(wait)
	for {
		ok, err := tryLockFile(f)
		if err != nil {
			f.Close()
			return nil, waited, err
		}
		if ok {
			return f, waited, nil
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, waited, errLockWait
		}
		waiting(!waited)
		waited = true
		select {
		case <-ctx.Done():
			f.Close()
			return nil, waited, ctx.Err()
		case <-time.After(keyLockPoll):
		}
	}
}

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
	var beat time.Time
	f, waited, err := waitLock(ctx, l.Run, "key.lock", keyLockWait, func(first bool) {
		if first {
			a.say("Waiting for another key request to end")
		}
		// The card of a waiting request says so: only the card of the
		// request the key waits for asks for a touch.
		if now := time.Now(); now.Sub(beat) >= queueBeat {
			a.asking.update(ipc.AskQueued, 0)
			beat = now
		}
	})
	switch {
	case err == nil:
		a.endQueue(waited)
		return &keyLock{f: f}
	case errors.Is(err, errLockWait):
		a.endQueue(true)
	}
	return nil
}

// placeOpenWait bounds the wait for another open of the same place: the
// key queue (keyLockWait), three touch waits and the mount fit into it.
const placeOpenWait = 6 * time.Minute

// lockPlace serializes the opens of one place, from the state check to the
// watcher registration: a second open waits for the first and then finds
// the place open, instead of mounting the vault the first one mounted and
// closing it on the failure. Like the key lock it is a convenience: a lock
// file that cannot be made lets the open go on unserialized (nil, nil). A
// holder past placeOpenWait is an error, the vault is left as it is.
func (a *App) lockPlace(ctx context.Context, l config.Layout, name string) (*keyLock, error) {
	f, _, err := waitLock(ctx, l.Run, "open-"+name+".lock", placeOpenWait, func(first bool) {
		if first {
			a.say("Waiting for another open of %s to end", name)
		}
	})
	switch {
	case err == nil:
		return &keyLock{f: f}, nil
	case errors.Is(err, errLockWait):
		return nil, fmt.Errorf("another open of %s still running after %v", name, placeOpenWait)
	case ctx.Err() != nil:
		return nil, ctx.Err()
	}
	return nil, nil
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
