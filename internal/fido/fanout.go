package fido

import (
	"context"
	"errors"
	"sync"
)

// fanOut sends one request to every device at once and returns the first
// answer that accept takes: the key the owner touches is the key that
// answers, whatever its place in the device list. A device list is ordered
// by port, not by intent; asking the keys in turn made the owner touch the
// first one, and a touch on another key was lost until the first timed out.
//
// The requests of the other keys are canceled (the tool process is killed)
// as soon as the request is decided, and fanOut waits for every one of them
// before it returns, so no tool still talks to a key afterwards; an answer
// that comes after the decision is destroyed. A canceled key may keep its
// LED on until its own touch timeout: the tool dies without a CTAPHID
// cancel, which only the process that holds the channel can send.
//
// The request is decided by the first accepted answer or by an error that
// means the owner acted on that key (ownerActed): a fingerprint miss on the
// key that was touched ends the request for all of them, so the retry of
// the caller asks every key again. Any other error (no credential, an
// answer accept rejects, a busy or missing key, unsupported hmac-secret,
// blocked fingerprint) belongs to that key alone, and the others are still
// waited for. When no key answers, the most telling error is returned
// (rank).
func fanOut[T any](ctx context.Context, devs []Device, one func(context.Context, Device) (T, error), accept func(T) error, destroy func(T)) (T, error) {
	var zero T
	if len(devs) == 0 {
		return zero, ErrNoDevice
	}
	if len(devs) == 1 {
		v, err := one(ctx, devs[0])
		if err != nil {
			return zero, err
		}
		if err := accept(v); err != nil {
			destroy(v)
			return zero, err
		}
		return v, nil
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type answer struct {
		v   T
		err error
	}
	ch := make(chan answer, len(devs))
	var wg sync.WaitGroup
	for _, d := range devs {
		wg.Add(1)
		go func(d Device) {
			defer wg.Done()
			v, err := one(cctx, d)
			ch <- answer{v, err}
		}(d)
	}
	var (
		won     bool
		winner  T
		decided error
		errs    []error
	)
	for range devs {
		r := <-ch
		if won || decided != nil {
			// Canceled after the decision: an answer that still came is
			// not used.
			if r.err == nil {
				destroy(r.v)
			}
			continue
		}
		if r.err == nil {
			if err := accept(r.v); err != nil {
				destroy(r.v)
				r.err = err
			} else {
				won, winner = true, r.v
				cancel()
				continue
			}
		}
		if ownerActed(r.err) {
			decided = r.err
			cancel()
			continue
		}
		errs = append(errs, r.err)
	}
	wg.Wait()
	switch {
	case won:
		return winner, nil
	case decided != nil:
		return zero, decided
	}
	return zero, rankErrors(errs)
}

// ownerActed reports an error that comes from the owner's action on that
// key: the fingerprint was read and not matched, or the request was denied
// on the key.
func ownerActed(err error) bool {
	return FingerprintMiss(err) || errors.Is(err, ErrDenied)
}

// rank orders the errors of keys that did not answer: lower is more
// telling. An error of the key itself (timeout, blocked fingerprint,
// protocol) comes before "not enrolled here", which comes before "no
// credential", then busy, then a key that went away.
func rank(err error) int {
	switch {
	case errors.Is(err, ErrNoDevice):
		return 5
	case errors.Is(err, ErrBusy):
		return 4
	case errors.Is(err, ErrNoCredentials):
		return 3
	case errors.Is(err, ErrNotAccepted):
		return 2
	case errors.Is(err, ErrTimeout):
		return 1
	}
	return 0
}

// rankErrors returns the most telling error, the earliest among equals.
func rankErrors(errs []error) error {
	var best error
	for _, e := range errs {
		if best == nil || rank(e) < rank(best) {
			best = e
		}
	}
	if best == nil {
		return ErrNoDevice
	}
	return best
}
