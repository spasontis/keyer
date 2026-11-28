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
		m, _, err = a.unwrapFIDO(ctx, j, name, h, false)
	}
	return m, err
}

// SlotAdd implements keyer slot add <place> <label>: M is unwrapped by a
// touch of an already enrolled key (or by the phrase), then the new key is
// touched. The new key can be inserted after the first touch: the wait lasts
// up to TouchTimeout.
func (a *App) SlotAdd(ctx context.Context, name, keyLabel string, phrase bool) error {
	if err := a.P.Harden(); err != nil {
		return fmt.Errorf("process hardening: %w", err)
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	keys, err := config.LoadKeyList(l.Keys())
	if err != nil {
		return err
	}
	key, ok := keys.Key(keyLabel)
	if !ok {
		return fmt.Errorf("key %q not in the key list: keyer key add %s", keyLabel, keyLabel)
	}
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
	m, err := a.unlockMaster(ctx, j, name, h, phrase)
	if err != nil {
		return err
	}
	defer m.Destroy()
	auth, err := a.authenticator(keys)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(a.touchTimeout())
	for {
		err = a.addKeySlot(ctx, j, name, auth, h, m, key)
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
	if err != nil {
		return err
	}
	if err := h.Seal(m); err != nil {
		return err
	}
	if err := keyslot.WriteHeader(p.spec.HeaderPath(), h); err != nil {
		return err
	}
	_ = j.Write(journal.Entry{Event: journal.SlotChange, Place: name, Slot: keyLabel, Cred: credTag(key.CredID), Result: journal.ResultOK, Detail: "add"})
	a.say("ok: slot \"%s\" added; update the off-machine copy of %s", keyLabel, p.spec.HeaderPath())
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
