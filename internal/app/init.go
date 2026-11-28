package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
)

// PhraseLabel is the label of the recovery phrase slot.
const PhraseLabel = "recovery"

// Init implements keyer init <place> [<key label>]: master key, slot of the
// inserted key, recovery phrase slot, container, vault label .keyer-id. The
// phrase is printed once and only to a terminal.
func (a *App) Init(ctx context.Context, name, keyLabel string) error {
	if err := config.ValidPlace(name); err != nil {
		return err
	}
	if !a.isTerminal(a.Out) {
		return errors.New("the phrase is printed only to a terminal: stdout is not a terminal")
	}
	if err := a.P.Harden(); err != nil {
		return fmt.Errorf("process hardening: %w", err)
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	if err := l.EnsureDirs(); err != nil {
		return err
	}
	keys, err := config.LoadKeyList(l.Keys())
	if err != nil {
		return err
	}
	key, err := pickKey(keys, keyLabel)
	if err != nil {
		return err
	}
	p, err := a.place(l, name, a.P.Backend())
	if err != nil {
		return err
	}
	if _, err := os.Lstat(p.spec.HeaderPath()); err == nil {
		return fmt.Errorf("place %q already exists", name)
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

	h, m, err := keyslot.NewHeader(a.P.Backend())
	if err != nil {
		return err
	}
	defer m.Destroy()
	if err := a.addKeySlot(ctx, j, name, auth, h, m, key); err != nil {
		return err
	}
	text, entropy, err := keyslot.NewPhrase()
	if err != nil {
		return err
	}
	defer text.Destroy()
	_, err = h.AddPhrase(m, PhraseLabel, entropy)
	entropy.Destroy()
	if err != nil {
		return err
	}
	if err := h.Seal(m); err != nil {
		return err
	}

	if err := os.MkdirAll(p.spec.Root, 0o700); err != nil {
		return err
	}
	pw, err := keyslot.VaultPassword(m, h.VaultID)
	if err != nil {
		return err
	}
	defer pw.Destroy()
	vctx, cancel := context.WithTimeout(ctx, a.vaultTimeout())
	defer cancel()
	if err := p.v.Create(vctx, pw.Bytes()); err != nil {
		return fmt.Errorf("container creation: %w", err)
	}
	if err := keyslot.WriteHeader(p.spec.HeaderPath(), h); err != nil {
		return fmt.Errorf("header write: %w", err)
	}
	if err := p.v.Open(vctx, pw.Bytes()); err != nil {
		a.emergencyClose(p.v)
		return fmt.Errorf("first open: %w", err)
	}
	ierr := errors.Join(
		vault.WriteID(p.v.MountPoint(), h.VaultID),
		os.MkdirAll(filepath.Join(p.v.MountPoint(), vault.SettingsDir), 0o700),
	)
	a.emergencyClose(p.v)
	if ierr != nil {
		return fmt.Errorf("vault label: %w", ierr)
	}
	_ = j.Write(journal.Entry{Event: journal.Init, Place: name, Slot: key.Label, Cred: credTag(key.CredID), Result: journal.ResultOK})

	fmt.Fprintf(a.Out, "Recovery phrase for vault %s. Write it on paper and keep it off this machine; it is not shown again:\n\n    ", name)
	_, _ = a.Out.Write(text.Bytes())
	fmt.Fprintf(a.Out, "\n\nKeep a copy of %s off this machine: the vault cannot be opened without the header.\n", p.spec.HeaderPath())
	return nil
}

func pickKey(keys *config.KeyList, label string) (*config.Key, error) {
	if len(keys.Keys) == 0 {
		return nil, errors.New("no keys: run keyer key add <label> first")
	}
	if label == "" {
		return &keys.Keys[0], nil
	}
	k, ok := keys.Key(label)
	if !ok {
		return nil, fmt.Errorf("key %q not in the key list", label)
	}
	return k, nil
}

// addKeySlot requests the hmac-secret output of the new key with a new PRF
// input and wraps M with it.
func (a *App) addKeySlot(ctx context.Context, j journal.Writer, name string, auth fido.Authenticator, h *keyslot.Header, m *secret.Buffer, key *config.Key) error {
	if key.RPID != keyslot.RPID {
		return fmt.Errorf("key %q: rp_id %q, expected %q", key.Label, key.RPID, keyslot.RPID)
	}
	in, err := keyslot.NewPRFInput()
	if err != nil {
		return err
	}
	a.say("Touch key \"%s\"", key.Label)
	out, err := a.requestHMAC(ctx, j, journal.OpenRequest, name, auth, key.Label, fido.AssertRequest{
		RPID: key.RPID, CredID: key.CredID, Salt: fido.PRFSalt(in),
	})
	if err != nil {
		return fmt.Errorf("key %q: %w", key.Label, err)
	}
	defer out.Destroy()
	_, err = h.AddFIDO2(m, key.Label, key.CredID, in, out)
	return err
}

// KeyAdd implements keyer key add <label>: a credential on the inserted key.
func (a *App) KeyAdd(ctx context.Context, label string) error {
	if err := keyslot.ValidLabel(label); err != nil {
		return err
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	if err := l.EnsureDirs(); err != nil {
		return err
	}
	keys, err := config.LoadKeyList(l.Keys())
	if err != nil {
		return err
	}
	if _, dup := keys.Key(label); dup {
		return fmt.Errorf("key %q already in the key list", label)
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
	uid := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, uid); err != nil {
		return err
	}
	if err := j.Write(journal.Entry{Event: journal.KeyAdd, Slot: label}); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	a.say("Touch key: creating credential \"%s\"", label)
	tctx, cancel := context.WithTimeout(ctx, a.touchTimeout())
	defer cancel()
	cred, err := auth.MakeCredential(tctx, fido.CredentialRequest{RPID: keyslot.RPID, UserName: "keyer", UserID: uid})
	if err != nil {
		return err
	}
	keys.Keys = append(keys.Keys, config.Key{Label: label, RPID: keyslot.RPID, CredID: cred.ID})
	if err := config.SaveKeyList(l.Keys(), keys); err != nil {
		return err
	}
	_ = j.Write(journal.Entry{Event: journal.KeyAdd, Slot: label, Cred: credTag(cred.ID), Result: journal.ResultOK})
	a.say("ok: key \"%s\" written to %s", label, l.Keys())
	return nil
}
