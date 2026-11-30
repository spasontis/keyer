package app

import (
	"context"
	"errors"
	"fmt"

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

// uvRetries is how many times a touch request is repeated after a
// fingerprint miss. The key checks one finger per request and answers
// FIDO_ERR_UV_INVALID; browsers repeat the request, libfido2 tools do not.
// The key blocks the fingerprint after its own limit (3 on a YubiKey Bio)
// and then answers FIDO_ERR_UV_BLOCKED, which ends the loop earlier.
const uvRetries = 2

// retryFingerprint runs one touch request and repeats it after a fingerprint
// miss, each time with a fresh touch timeout. With pin there is no repeat:
// a wrong PIN is not retried blindly.
func (a *App) retryFingerprint(ctx context.Context, pin bool, f func(context.Context) error) error {
	for i := 0; ; i++ {
		tctx, cancel := context.WithTimeout(ctx, a.touchTimeout())
		err := f(tctx)
		cancel()
		if pin || i == uvRetries || !fido.FingerprintMiss(err) {
			return err
		}
		a.asking.update(ipc.AskMiss, 0)
		a.say("Fingerprint not recognized: touch the key again")
	}
}
