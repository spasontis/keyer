package app

import (
	"errors"
	"fmt"

	"github.com/spasontis/keyer/internal/fido"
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
