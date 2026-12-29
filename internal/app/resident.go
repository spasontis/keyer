package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/secret"
)

// ProbeInput is the PRF input of the check that key add runs before
// creating a resident credential. Its output is discarded; the input only
// keeps the probe apart from slot, check and OpenPGP salts.
var ProbeInput = []byte("keyer/probe/v1")

// ResidentSlot is the journal slot name of a request to a resident
// credential before the key has answered: which slot it opens is known only
// from the user ID in the response.
const ResidentSlot = "resident"

// errNotEnrolled wraps ErrNoCredentials: the inserted key answered, but no
// slot of the vault names its user ID. Fallback treats it like a key
// without the credential, so the next slot or device is tried.
var errNotEnrolled = fmt.Errorf("%w: the inserted key has no slot in this vault", fido.ErrNoCredentials)

// errOtherKey means only keys other than the one a new slot is for
// answered; slot add then asks to leave the new key alone and repeats.
var errOtherKey = fmt.Errorf("%w: not the key of the new slot", fido.ErrNotAccepted)

// userTag is the journal and message name of a resident credential: the
// first 8 hex characters of SHA-256 of the user ID, as credTag does for a
// credential ID.
func userTag(uid []byte) string { return config.CredTag(uid) }

// target is the key a new slot is made for.
type target struct {
	// legacy is a non-resident credential from keys.json; nil means the
	// resident credential of the inserted key.
	legacy *config.Key
	// label is the slot label; empty means the keys.json label of the user
	// ID or key-<tag>.
	label string
	// userID is the user ID that keys.json gives the label; the inserted key
	// must answer with it.
	userID []byte
	// pin asks for the PIN instead of the fingerprint.
	pin bool
}

// accept limits a request to the key of userID: with two keys inserted,
// the answer of the other one is skipped. nil when any key will do.
func (t target) accept() func([]byte) bool {
	if t.userID == nil {
		return nil
	}
	uid := t.userID
	return func(got []byte) bool { return string(got) == string(uid) }
}

// pickTarget chooses between a credential ID from keys.json and the
// resident credential of the inserted key. A label of a non-resident key
// keeps the earlier path; with no label, a key list of only non-resident
// keys keeps it too, so existing setups behave as before. Everything else
// goes to the resident credential, which needs no keys.json at all.
func pickTarget(keys *config.KeyList, label string) target {
	if label == "" {
		resident := false
		for _, k := range keys.Keys {
			resident = resident || k.Resident
		}
		if len(keys.Keys) > 0 && !resident {
			return target{legacy: &keys.Keys[0], label: keys.Keys[0].Label}
		}
		return target{}
	}
	k, ok := keys.Key(label)
	switch {
	case !ok:
		return target{label: label}
	case k.Resident:
		return target{label: label, userID: k.UserID}
	default:
		return target{legacy: k, label: label}
	}
}

// requestResident writes the request to the journal with fsync and only then
// queries the key, as requestHMAC does. A non-nil salt2 rides on the same
// touch (gpg_with_open); the journal line says so.
func (a *App) requestResident(ctx context.Context, j journal.Writer, event, name string, auth fido.Authenticator, label string, salt [32]byte, salt2 *[32]byte, pin bool, accept func([]byte) bool) (fido.Discovered, error) {
	if label == "" {
		label = ResidentSlot
	}
	e := journal.Entry{Event: event, Place: name, Slot: label}
	if salt2 != nil {
		e.Detail = gpgWithOpenDetail
	}
	if err := j.Write(e); err != nil {
		return fido.Discovered{}, fmt.Errorf("journal: %w; key not queried", err)
	}
	var d fido.Discovered
	err := a.withCard(ctx, cardSubject(event, name, label), func() error {
		return a.retryTouch(ctx, pin, func(tctx context.Context) error {
			var err error
			d, err = auth.Discover(tctx, fido.DiscoverRequest{RPID: keyslot.RPID, Salt: salt, Salt2: salt2, PIN: pin, Accept: accept})
			return err
		})
	})
	return d, err
}

// unwrapResident opens M with the one touch that all resident slots share:
// the salt is common, the user ID in the response picks the slot, and
// AES-GCM confirms it. A non-nil gw adds its salt to the same touch and
// receives the second output once M is unwrapped.
func (a *App) unwrapResident(ctx context.Context, j journal.Writer, name string, h *keyslot.Header, auth fido.Authenticator, pin bool, gw *gpgWith) (*secret.Buffer, *keyslot.Slot, error) {
	rk := h.SlotsOf(keyslot.KindFIDO2RK)
	if len(rk) == 0 {
		return nil, nil, fido.ErrNoCredentials
	}
	enrolled := func(uid []byte) bool { _, ok := h.SlotByUserID(uid); return ok }
	var salt2 *[32]byte
	if gw != nil {
		salt2 = &gw.salt
	}
	d, err := a.requestResident(ctx, j, journal.OpenRequest, name, auth, "", fido.PRFSalt(rk[0].PRFInput), salt2, pin, enrolled)
	if errors.Is(err, fido.ErrNotAccepted) {
		return nil, nil, errNotEnrolled
	}
	if err != nil {
		if salt2 != nil && errors.Is(err, fido.ErrProtocol) {
			err = fmt.Errorf("%w; the open asked for the OpenPGP key too: without %s in gpg_with_open of machine.json it sends one salt", err, name)
		}
		return nil, nil, err
	}
	// A closure, not defer d.Destroy(): the second output may move to gw
	// below, and a deferred method value would wipe it anyway.
	defer func() { d.Destroy() }()
	s, ok := h.SlotByUserID(d.UserID)
	if !ok {
		return nil, nil, errNotEnrolled
	}
	m, err := h.Unwrap(s.ID, d.HMAC)
	if err == nil && gw != nil && d.HMAC2 != nil {
		gw.out, gw.user, d.HMAC2 = d.HMAC2, d.UserID, nil
	}
	return m, s, err
}

// addResidentSlot asks the resident credential of the inserted key for the
// output with the vault's resident salt and wraps M with it.
func (a *App) addResidentSlot(ctx context.Context, j journal.Writer, name string, auth fido.Authenticator, h *keyslot.Header, m *secret.Buffer, keys *config.KeyList, t target) (*keyslot.Slot, error) {
	if t.label != "" {
		if err := keyslot.ValidLabel(t.label); err != nil {
			return nil, err
		}
		if _, dup := h.Slot(t.label); dup {
			return nil, fmt.Errorf("slot %q already exists", t.label)
		}
	}
	in, err := h.ResidentPRFInput()
	if err != nil {
		return nil, err
	}
	if t.label != "" {
		a.say("Touch key \"%s\"", t.label)
	} else {
		a.say("Touch key")
	}
	// The key of the new slot only: with the enrolled key still inserted,
	// its answer is skipped and the new key is waited for (fanOut).
	want := t.accept()
	var mu sync.Mutex
	var had *keyslot.Slot
	accept := func(uid []byte) bool {
		if s, enrolled := h.SlotByUserID(uid); enrolled {
			mu.Lock()
			had = s
			mu.Unlock()
			return false
		}
		return want == nil || want(uid)
	}
	d, err := a.requestResident(ctx, j, journal.OpenRequest, name, auth, t.label, fido.PRFSalt(in), nil, t.pin, accept)
	if errors.Is(err, fido.ErrNotAccepted) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case t.userID != nil:
			return nil, fmt.Errorf("%w: the inserted key is not %q (expected user %s)", errOtherKey, t.label, userTag(t.userID))
		case had != nil:
			return nil, fmt.Errorf("%w: the inserted key already has slot %q in this vault", errOtherKey, had.Label)
		}
		return nil, errOtherKey
	}
	if errors.Is(err, fido.ErrNoCredentials) {
		return nil, fmt.Errorf("%w: run keyer key add <label> with this key first", err)
	}
	if err != nil {
		return nil, err
	}
	defer d.HMAC.Destroy()
	if t.userID != nil && string(t.userID) != string(d.UserID) {
		return nil, fmt.Errorf("the inserted key is not %q (user %s, expected %s)", t.label, userTag(d.UserID), userTag(t.userID))
	}
	if s, dup := h.SlotByUserID(d.UserID); dup {
		return nil, fmt.Errorf("the inserted key already has slot %q in this vault", s.Label)
	}
	label := t.label
	if label == "" {
		if k, ok := keys.ByUserID(d.UserID); ok {
			label = k.Label
		} else {
			label = "key-" + userTag(d.UserID)
		}
	}
	return h.AddFIDO2RK(m, label, d.UserID, in, d.HMAC)
}

// swapPoll is the device poll interval while waiting for a key swap.
const swapPoll = 200 * time.Millisecond

// waitSwap waits until exactly one key is inserted. After a key touch
// (swapped=false) it also waits for the inserted set to change first:
// without credential IDs, asking the key that just unwrapped M would cost
// a touch and answer with an enrolled user ID.
func (a *App) waitSwap(ctx context.Context, auth fido.Authenticator, label string, swapped bool) error {
	deadline := time.Now().Add(a.touchTimeout())
	said := false
	for {
		devs, err := auth.Devices(ctx)
		if err != nil {
			return err
		}
		if len(devs) != 1 {
			swapped = true
		} else if swapped {
			return nil
		}
		if !said {
			a.say("Leave only key \"%s\" inserted", label)
			said = true
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: key %q not inserted alone in time", fido.ErrTimeout, label)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(swapPoll):
		}
	}
}
