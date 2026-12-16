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
// phrase is read, not generated: one phrase, issued by keyer phrase new,
// opens every vault and derives the phrase OpenPGP key, so one paper
// covers all of them. The phrase slot KEK is bound to the vault ID and the
// slot ID, so the same phrase gives a different KEK in each vault.
func (a *App) Init(ctx context.Context, name, keyLabel string) error {
	return a.InitWith(ctx, name, keyLabel, false)
}

// InitWith is Init with --pin: the touch of the first slot asks for the PIN
// instead of the fingerprint.
func (a *App) InitWith(ctx context.Context, name, keyLabel string, pin bool) error {
	if err := config.ValidPlace(name); err != nil {
		return err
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
	if pin {
		if f, ok := a.In.(*os.File); !ok || !a.isTerminal(f) {
			return errors.New("--pin requires a terminal: the PIN is entered into the libfido2 tool")
		}
	}
	t := pickTarget(keys, keyLabel)
	t.pin = pin
	p, err := a.place(l, name, a.P.Backend())
	if err != nil {
		return err
	}
	if _, err := os.Lstat(p.spec.HeaderPath()); err == nil {
		return fmt.Errorf("place %q already exists", name)
	}
	// The phrase is read before the touch: a mistyped phrase costs nothing.
	entropy, err := a.readPhrase()
	if err != nil {
		return err
	}
	defer entropy.Destroy()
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
	slot, err := a.addTargetSlot(ctx, j, name, auth, h, m, keys, t)
	if err != nil {
		return pinHint(err, pin, "keyer init "+name)
	}
	if _, err := h.AddPhrase(m, PhraseLabel, entropy); err != nil {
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
	_ = j.Write(journal.Entry{Event: journal.Init, Place: name, Slot: slot.Label, Cred: slotTag(slot), Result: journal.ResultOK})

	fmt.Fprintf(a.Out, "ok: vault %s created, it opens with the key and with the recovery phrase\n", name)
	fmt.Fprintf(a.Out, "Keep a copy of %s off this machine: the vault cannot be opened without the header.\n", p.spec.HeaderPath())
	return nil
}

// slotTag is the journal name of the credential behind a key slot.
func slotTag(s *keyslot.Slot) string {
	if s.Kind == keyslot.KindFIDO2RK {
		return userTag(s.UserID)
	}
	return credTag(s.CredID)
}

// addTargetSlot adds the slot of a resident or a non-resident key.
func (a *App) addTargetSlot(ctx context.Context, j journal.Writer, name string, auth fido.Authenticator, h *keyslot.Header, m *secret.Buffer, keys *config.KeyList, t target) (*keyslot.Slot, error) {
	if t.legacy != nil {
		return a.addKeySlot(ctx, j, name, auth, h, m, t.legacy, t.pin)
	}
	return a.addResidentSlot(ctx, j, name, auth, h, m, keys, t)
}

// addKeySlot requests the hmac-secret output of the new non-resident key
// with a new PRF input and wraps M with it.
func (a *App) addKeySlot(ctx context.Context, j journal.Writer, name string, auth fido.Authenticator, h *keyslot.Header, m *secret.Buffer, key *config.Key, pin bool) (*keyslot.Slot, error) {
	if key.RPID != keyslot.RPID {
		return nil, fmt.Errorf("key %q: rp_id %q, expected %q", key.Label, key.RPID, keyslot.RPID)
	}
	in, err := keyslot.NewPRFInput()
	if err != nil {
		return nil, err
	}
	a.say("Touch key \"%s\"", key.Label)
	out, err := a.requestHMAC(ctx, j, journal.OpenRequest, name, auth, key.Label, fido.AssertRequest{
		RPID: key.RPID, CredID: key.CredID, Salt: fido.PRFSalt(in), PIN: pin,
	})
	if err != nil {
		return nil, fmt.Errorf("key %q: %w", key.Label, err)
	}
	defer out.Destroy()
	return h.AddFIDO2(m, key.Label, key.CredID, in, out)
}

// KeyAdd implements keyer key add <label>: a resident credential on the
// inserted key. Before creating it, a probe assertion checks that the key
// holds no Keyer credential yet: with credProtect=uv-required the key
// reveals one only after user verification, so the probe costs a touch, but
// it needs no PIN in Keyer (credential management would). With pin the
// probe asks for the PIN instead of the fingerprint. A second
// credential is refused rather than created: the vaults and OpenPGP keys
// derived from the first one would then depend on which one answers.
func (a *App) KeyAdd(ctx context.Context, label string, pin bool) error {
	if err := keyslot.ValidLabel(label); err != nil {
		return err
	}
	if pin {
		if f, ok := a.In.(*os.File); !ok || !a.isTerminal(f) {
			return errors.New("--pin requires a terminal: the PIN is entered into the libfido2 tool")
		}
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
	devs, err := auth.Devices(ctx)
	if err != nil {
		return err
	}
	switch len(devs) {
	case 0:
		return fido.ErrNoDevice
	case 1:
	default:
		return errors.New("more than one key inserted: leave one")
	}
	a.say("Touch key: checking that it holds no Keyer credential yet")
	// The probe is journaled as a check: it reads, it writes nothing to the key.
	d, err := a.requestResident(ctx, j, journal.CheckRequest, "", auth, label, fido.PRFSalt(ProbeInput), nil, pin, nil)
	switch {
	case err == nil:
		d.HMAC.Destroy()
		tag := userTag(d.UserID)
		if k, ok := keys.ByUserID(d.UserID); ok {
			tag = fmt.Sprintf("%s, %q in the key list", tag, k.Label)
		}
		return fmt.Errorf("the key already holds a Keyer credential (user %s): nothing created", tag)
	case errors.Is(err, fido.ErrManyCredentials):
		return err
	case !errors.Is(err, fido.ErrNoCredentials):
		return fmt.Errorf("probe for an existing credential: %w", pinHint(err, pin, "keyer key add "+label))
	}
	// A random user ID: a resident credential with the same rp_id and user
	// ID replaces the earlier one, so a fixed ID would let a repeated key
	// add destroy the credential silently.
	uid := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, uid); err != nil {
		return err
	}
	if err := j.Write(journal.Entry{Event: journal.KeyAdd, Slot: label, Cred: userTag(uid)}); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	a.say("Touch key: creating credential \"%s\"", label)
	// A repeat after a miss or a timeout reuses uid: a credential the key
	// did create replaces itself, no second one appears.
	err = a.withCard(ctx, "key add "+label, func() error {
		return a.retryTouch(ctx, pin, func(tctx context.Context) error {
			_, err := auth.MakeCredential(tctx, fido.CredentialRequest{RPID: keyslot.RPID, UserName: "keyer", UserID: uid, Resident: true})
			return err
		})
	})
	if err != nil {
		return err
	}
	keys.Keys = append(keys.Keys, config.Key{Label: label, RPID: keyslot.RPID, Resident: true, UserID: uid})
	if err := config.SaveKeyList(l.Keys(), keys); err != nil {
		return fmt.Errorf("credential created on the key, label not saved: %w", err)
	}
	_ = j.Write(journal.Entry{Event: journal.KeyAdd, Slot: label, Cred: userTag(uid), Result: journal.ResultOK})
	a.say("ok: resident credential \"%s\" created on the key (user %s); other machines find it on the key, %s only names it", label, userTag(uid), l.Keys())
	return nil
}
