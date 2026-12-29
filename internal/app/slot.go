package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
)

// unlockMaster unwraps M by a touch of an enrolled key or by the phrase.
func (a *App) unlockMaster(ctx context.Context, j journal.Writer, name string, h *keyslot.Header, phrase bool) (*secret.Buffer, error) {
	var m *secret.Buffer
	var err error
	if phrase {
		m, _, err = a.unwrapPhrase(j, name, h)
	} else {
		m, _, err = a.unwrapFIDO(ctx, j, name, h, false, nil)
	}
	return m, err
}

// SlotAdd implements keyer slot add <place> <label>: M is unwrapped by a
// touch of an already enrolled key (or by the phrase), then the new key is
// touched. The new key can be inserted after the first touch: the wait lasts
// up to TouchTimeout. A label of a non-resident key in keys.json adds a
// credential ID slot; any other label adds a resident slot for the key that
// is inserted alone after the first touch.
func (a *App) SlotAdd(ctx context.Context, name, keyLabel string, phrase bool) error {
	if err := a.P.Harden(); err != nil {
		return fmt.Errorf("process hardening: %w", err)
	}
	if err := keyslot.ValidLabel(keyLabel); err != nil {
		return err
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	keys, err := config.LoadKeyList(l.Keys())
	if err != nil {
		return err
	}
	t := pickTarget(keys, keyLabel)
	p, h, err := a.placeWithHeader(l, name)
	if err != nil {
		return err
	}
	if _, dup := h.Slot(keyLabel); dup {
		return fmt.Errorf("slot %q already exists", keyLabel)
	}
	j, closeJ, err := a.journal(l)
	if err != nil {
		return err
	}
	defer closeJ()
	auth, err := a.authenticator(keys)
	if err != nil {
		return err
	}
	// Two keys inserted before the first touch: the enrolled one and the
	// new one. Removing the enrolled one is then the swap waitSwap waits for.
	swapped := phrase
	if devs, err := auth.Devices(ctx); err == nil && len(devs) != 1 {
		swapped = true
	}
	m, err := a.unlockMaster(ctx, j, name, h, phrase)
	if err != nil {
		return err
	}
	defer m.Destroy()
	var slot *keyslot.Slot
	if t.legacy != nil {
		deadline := time.Now().Add(a.touchTimeout())
		for {
			slot, err = a.addKeySlot(ctx, j, name, auth, h, m, t.legacy, false)
			if err == nil || !fido.Fallback(err) || time.Now().After(deadline) {
				break
			}
			a.say("Insert key \"%s\"", keyLabel)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
	} else {
		// Two keys inserted: every key is asked and only the new one is
		// accepted (addResidentSlot), so the enrolled key may stay in; that
		// keeps open places open, since removing it closes them. When the
		// backend cannot wait for the new key past the enrolled one (a
		// system dialog answers with the key touched), or the new key is
		// not inserted, the swap below follows.
		direct := false
		if devs, err := auth.Devices(ctx); err == nil && len(devs) > 1 {
			direct = true
			slot, err = a.addResidentSlot(ctx, j, name, auth, h, m, keys, t)
			if errors.Is(err, errOtherKey) {
				direct = false
			} else if err != nil {
				return err
			}
		}
		if !direct {
			if err := a.waitSwap(ctx, auth, keyLabel, swapped); err != nil {
				return err
			}
			slot, err = a.addResidentSlot(ctx, j, name, auth, h, m, keys, t)
		}
	}
	if err != nil {
		return err
	}
	if err := h.Seal(m); err != nil {
		return err
	}
	if err := keyslot.WriteHeader(p.spec.HeaderPath(), h); err != nil {
		return err
	}
	_ = j.Write(journal.Entry{Event: journal.SlotChange, Place: name, Slot: slot.Label, Cred: slotTag(slot), Result: journal.ResultOK, Detail: "add"})
	a.say("ok: slot \"%s\" added; update the off-machine copy of %s", slot.Label, p.spec.HeaderPath())
	return nil
}

// SlotRemove implements keyer slot remove <place> <label>. M does not change:
// a copy of the old header still opens with the removed key. If M leaks, the
// vault is created anew.
func (a *App) SlotRemove(ctx context.Context, name, label string, phrase bool) error {
	if err := a.P.Harden(); err != nil {
		return fmt.Errorf("process hardening: %w", err)
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	p, h, err := a.placeWithHeader(l, name)
	if err != nil {
		return err
	}
	if _, ok := h.Slot(label); !ok {
		return fmt.Errorf("slot %q not found", label)
	}
	if len(h.Slots) == 1 {
		return keyslot.ErrLastSlot
	}
	j, closeJ, err := a.journal(l)
	if err != nil {
		return err
	}
	defer closeJ()
	m, err := a.unlockMaster(ctx, j, name, h, phrase)
	if err != nil {
		return err
	}
	defer m.Destroy()
	if err := h.RemoveSlot(label); err != nil {
		return err
	}
	if err := h.Seal(m); err != nil {
		return err
	}
	if err := keyslot.WriteHeader(p.spec.HeaderPath(), h); err != nil {
		return err
	}
	_ = j.Write(journal.Entry{Event: journal.SlotChange, Place: name, Slot: label, Result: journal.ResultOK, Detail: "remove"})
	a.say("ok: slot \"%s\" removed. Master key unchanged: old header copies still open with the removed key", label)
	return nil
}

// Enroll implements keyer enroll <place> <label>: if the place does not
// exist, Init with this key; if it exists, SlotAdd of this key (second
// hardware key).
func (a *App) Enroll(ctx context.Context, name, keyLabel string, phrase bool) error {
	if err := config.ValidPlace(name); err != nil {
		return err
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	root, err := l.PlaceRoot(name)
	if err != nil {
		return err
	}
	_, err = os.Lstat(vault.Spec{Root: root}.HeaderPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
		return a.Init(ctx, name, keyLabel)
	case err != nil:
		return err
	}
	if keyLabel == "" {
		return errors.New("place already exists: new key label required")
	}
	return a.SlotAdd(ctx, name, keyLabel, phrase)
}
