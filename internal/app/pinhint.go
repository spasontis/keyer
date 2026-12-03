package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
)

// pinHint adds the retry line with --pin to a failed fingerprint check. The
// key counts fingerprint misses (uv retries) and blocks the fingerprint
// after the last one, so another touch is not a safe way out; the PIN is.
// Without pin the error is returned as is: the PIN was already asked for.
func pinHint(err error, pin bool, retry string) error {
	if pin || err == nil {
		return err
	}
	if errors.Is(err, fido.ErrUVRequired) || errors.Is(err, fido.ErrUVBlocked) {
		return fmt.Errorf("%w; retry with the PIN: %s --pin", err, retry)
	}
	return err
}

// touchRepeats is how many times a touch request is repeated after a
// fingerprint miss or a touch timeout: three requests in all. The key checks
// one finger per request and answers FIDO_ERR_UV_INVALID; browsers repeat
// the request, libfido2 tools do not. The key blocks the fingerprint after
// its own limit (3 on a YubiKey Bio) and then answers FIDO_ERR_UV_BLOCKED,
// which ends the loop earlier. The owner sees the panel card once and
// touches again without waiting for an agent to rerun the command.
const touchRepeats = 2

// touchPause is the default pause before a repeat: the panel shows the miss
// or the timeout before the key waits again. It covers noticing the red card
// and placing the finger again (about 0.3 s): a finger still lying askew when
// the key waits again is read at once and spends another attempt.
const touchPause = 700 * time.Millisecond

func (a *App) touchPause() time.Duration {
	if a.TouchPause > 0 {
		return a.TouchPause
	}
	return touchPause
}

// touchTimedOut reports a touch request that ended without a touch: the key
// timeout, or the touch wait of this request while ctx is still alive.
func touchTimedOut(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	return errors.Is(err, fido.ErrTimeout) || errors.Is(err, context.DeadlineExceeded)
}

// retryTouch runs one touch request and repeats it after a fingerprint miss
// or a touch timeout, after a short pause and each time with a fresh touch
// timeout. With pin there is no repeat: a wrong PIN is not retried blindly.
func (a *App) retryTouch(ctx context.Context, pin bool, f func(context.Context) error) error {
	// Queued behind another key request, the repeats included (keylock.go).
	lk := a.lockKey(ctx)
	defer lk.release()
	for i := 0; ; i++ {
		tctx, cancel := context.WithTimeout(ctx, a.touchTimeout())
		err := f(tctx)
		cancel()
		if pin || i == touchRepeats {
			return err
		}
		switch {
		case fido.FingerprintMiss(err):
			a.asking.update(ipc.AskMiss, 0)
			a.say("Fingerprint not recognized: touch the key again")
		case touchTimedOut(ctx, err):
			a.say("No touch in time: touch the key")
		default:
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(a.touchPause()):
		}
		a.asking.update(ipc.AskPending, 0)
	}
}
