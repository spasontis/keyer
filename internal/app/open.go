package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
)

// OpenOptions selects the fallback open paths.
type OpenOptions struct {
	// PIN makes the libfido2 tool in the terminal or the system dialog ask for the PIN.
	PIN bool
	// Phrase reads the recovery phrase from the terminal or a stdin pipe.
	Phrase bool
	// IfClosed is the script form: an open vault whose label matches is
	// success without a key request (after watcher registration);
	// otherwise the normal open. Exit 0 means the vault is open either way.
	IfClosed bool
}

// ErrNotArmed means the watcher is not armed to accept an open vault.
var ErrNotArmed = errors.New("open refused: watcher not armed or no key")

// Open opens the vault of a place. Order: process hardening, journal,
// watcher, header, place lock, state, journal entry, key request, header
// MAC check, mount, vault label, watcher registration. A failure after
// mount closes the vault.
func (a *App) Open(ctx context.Context, name string, o OpenOptions) (err error) {
	if o.PIN && o.Phrase {
		return errors.New("--pin and --phrase are mutually exclusive")
	}
	if err := a.P.Harden(); err != nil {
		return fmt.Errorf("process hardening: %w", err)
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	j, closeJ, err := a.journal(l)
	if err != nil {
		return err
	}
	defer closeJ()
	fail := func(slot string, e error) error {
		_ = j.Write(journal.Entry{Event: journal.OpenFail, Place: name, Slot: slot, Result: journal.ResultError, Detail: e.Error()})
		return e
	}

	wc, err := a.watcher(l)
	if err != nil {
		return fail("", err)
	}
	st, err := wc.Call(ctx, ipc.Request{Op: ipc.OpPing})
	if err != nil {
		return fail("", err)
	}
	if !st.Healthy || !st.KeyPresent {
		return fail("", ErrNotArmed)
	}

	p, h, err := a.placeWithHeader(l, name)
	if err != nil {
		return fail("", err)
	}
	// One open of a place at a time: the state below is checked again
	// after another open of the place ends (keylock.go).
	pl, err := a.lockPlace(ctx, l, name)
	if err != nil {
		return fail("", err)
	}
	defer pl.release()
	cur, serr := p.v.State(ctx)
	if serr == nil && cur == vault.StateOpen {
		if err := vault.CheckID(p.v.MountPoint(), h.VaultID); err != nil {
			return fail("", err)
		}
		if _, err := wc.Call(ctx, registerRequest(p, h, a.openSettings(p), false)); err != nil {
			a.emergencyClose(p.v)
			return fail("", fmt.Errorf("watcher registration: %w; vault closed", err))
		}
		if o.IfClosed {
			a.say("ok: %s already open, key not queried", name)
		} else {
			a.say("ok: %s already open", name)
		}
		return nil
	}
	if serr != nil || cur == vault.StateFail {
		return fail("", fmt.Errorf("vault state unknown (FAILED): %v; run keyer close %s first", serr, name))
	}

	var m *secret.Buffer
	var slot *keyslot.Slot
	var gw *gpgWith
	defer func() { gw.destroy() }()
	if o.Phrase {
		m, slot, err = a.unwrapPhrase(j, name, h)
	} else {
		gw = a.gpgWithOpen(l, name)
		m, slot, err = a.unwrapFIDO(ctx, j, name, h, o.PIN, gw)
		err = pinHint(err, o.PIN, "keyer open "+name)
	}
	label := ""
	if slot != nil {
		label = slot.Label
	}
	if err != nil {
		return fail(label, err)
	}
	pw, err := keyslot.VaultPassword(m, h.VaultID)
	m.Destroy()
	if err != nil {
		return fail(label, err)
	}
	vctx, cancel := context.WithTimeout(ctx, a.vaultTimeout())
	err = p.v.Open(vctx, pw.Bytes())
	cancel()
	pw.Destroy()
	if err != nil {
		a.emergencyClose(p.v)
		return fail(label, fmt.Errorf("mount: %w", err))
	}
	if err := vault.CheckID(p.v.MountPoint(), h.VaultID); err != nil {
		a.emergencyClose(p.v)
		return fail(label, err)
	}
	if _, err := wc.Call(ctx, registerRequest(p, h, a.openSettings(p), true)); err != nil {
		a.emergencyClose(p.v)
		return fail(label, fmt.Errorf("watcher registration: %w; vault closed", err))
	}
	if err := j.Write(journal.Entry{Event: journal.OpenOK, Place: name, Slot: label, Result: journal.ResultOK}); err != nil {
		a.emergencyClose(p.v)
		return fmt.Errorf("journal: %w; vault closed", err)
	}
	a.say("ok: %s opened (%s)", name, label)
	if gw != nil && gw.out != nil {
		a.gpgAfterOpen(ctx, j, name, p.v.MountPoint(), gw)
	}
	return nil
}

// registerRequest registers an open place with its root and vault_id: the
// watcher uses them to verify that it sees the same vault. The timers come
// from the settings; nil settings means none. fresh means the vault was
// mounted by this open.
func registerRequest(p *place, h *keyslot.Header, s *config.Settings, fresh bool) ipc.Request {
	r := ipc.Request{Op: ipc.OpRegister, Place: p.spec.Place, Root: p.spec.Root, VaultID: hex.EncodeToString(h.VaultID), Fresh: fresh}
	if s != nil {
		r.MaxOpen, r.IdleClose = s.MaxOpen, s.IdleClose
	}
	return r
}

// openSettings reads the settings of a vault just opened for its timers.
// The vault stays open without them: settings are edited inside it. A
// missing file means no timers; an unreadable one prints a WARNING, and
// key removal and keyer close still close the vault.
func (a *App) openSettings(p *place) *config.Settings {
	s, err := config.LoadSettings(vault.SettingsPath(p.v.MountPoint()))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		a.say("WARNING: %s: settings: %v; max_open and idle_close are off until the next open", p.spec.Place, err)
		return nil
	}
	return s
}

// emergencyClose runs a graceful, then a forced close without the close sequence.
func (a *App) emergencyClose(v vault.Vault) {
	ctx, cancel := context.WithTimeout(context.Background(), a.vaultTimeout())
	defer cancel()
	if err := v.Close(ctx, false); err == nil {
		if st, err := v.State(ctx); err == nil && st == vault.StateClosed {
			return
		}
	}
	if err := v.Close(ctx, true); err != nil {
		a.say("error: vault %s not closed: %v", v.Name(), err)
	}
}

// TouchText is the notification text outside a terminal: the place name
// only, no settings data.
func TouchText(place string) string { return place + ": touch the key" }

// promptNotifyTimeout bounds the notification program.
const promptNotifyTimeout = 3 * time.Second

// promptTouch prints the touch prompt and registers the request with the
// request panel. Without a terminal on stdin, stdout or stderr (an agent, a
// desktop launcher, a script) and without a panel that shows the request,
// the prompt also goes to the platform notification. A failed notification
// is a WARNING: the open continues, the key LED blinks anyway. The returned
// function reports the touch result to the panel.
func (a *App) promptTouch(ctx context.Context, name string) func(error) {
	a.say("Touch key (%s)", name)
	t, shown := a.beginAsk(ctx, name, a.source())
	a.asking = t
	done := func(err error) {
		a.asking = nil
		t.finish(err)
	}
	if shown || (a.isTerminal(a.In) && a.isTerminal(a.Out) && a.isTerminal(a.Err)) {
		return done
	}
	a.notify(ctx, TouchText(name))
	return done
}

// notify shows the platform notification.
func (a *App) notify(ctx context.Context, text string) {
	pr, err := a.P.Prompter()
	if err != nil {
		a.say("WARNING: touch notification: %v", err)
		return
	}
	if pr == nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, promptNotifyTimeout)
	defer cancel()
	if err := pr.Prompt(pctx, text); err != nil {
		a.say("WARNING: touch notification: %v", err)
	}
}

// requestHMAC writes the request to the journal with fsync and only then
// queries the key. If the write fails, there is no request.
func (a *App) requestHMAC(ctx context.Context, j journal.Writer, event, name string, auth fido.Authenticator, label string, req fido.AssertRequest) (*secret.Buffer, error) {
	if err := j.Write(journal.Entry{Event: event, Place: name, Slot: label, Cred: credTag(req.CredID)}); err != nil {
		return nil, fmt.Errorf("journal: %w; key not queried", err)
	}
	var out *secret.Buffer
	err := a.withCard(ctx, cardSubject(event, name, label), func() error {
		return a.retryTouch(ctx, req.PIN, func(tctx context.Context) error {
			var err error
			out, err = auth.HMACSecret(tctx, req)
			return err
		})
	})
	return out, err
}

// unwrapFIDO opens M with a key touch. Resident slots go first: one touch
// covers all of them. Then the credential ID slots, one request each, as
// before resident slots existed. A non-nil gw rides on the resident touch
// only: the OpenPGP key comes from the resident credential.
func (a *App) unwrapFIDO(ctx context.Context, j journal.Writer, name string, h *keyslot.Header, pin bool, gw *gpgWith) (m *secret.Buffer, s *keyslot.Slot, err error) {
	done := func(error) {}
	defer func() { done(err) }()
	return a.unwrapFIDOKey(ctx, j, name, h, pin, gw, &done)
}

// unwrapFIDOKey is unwrapFIDO; done is set once the touch is requested.
func (a *App) unwrapFIDOKey(ctx context.Context, j journal.Writer, name string, h *keyslot.Header, pin bool, gw *gpgWith, done *func(error)) (*secret.Buffer, *keyslot.Slot, error) {
	slots := h.SlotsOf(keyslot.KindFIDO2)
	resident := len(h.SlotsOf(keyslot.KindFIDO2RK)) > 0
	if len(slots) == 0 && !resident {
		return nil, nil, errors.New("header has no key slots: use --phrase")
	}
	if pin {
		if f, ok := a.In.(*os.File); !ok || !a.isTerminal(f) {
			return nil, nil, errors.New("--pin requires a terminal: the PIN is entered into the libfido2 tool")
		}
	}
	auth, err := a.listedAuthenticator()
	if err != nil {
		return nil, nil, err
	}
	*done = a.promptTouch(ctx, name)
	var last error = fido.ErrNoCredentials
	if resident {
		m, s, err := a.unwrapResident(ctx, j, name, h, auth, pin, gw)
		if err == nil {
			return m, s, nil
		}
		last = err
		if !fido.Fallback(err) {
			return nil, s, err
		}
	}
	for _, s := range slots {
		out, err := a.requestHMAC(ctx, j, journal.OpenRequest, name, auth, s.Label, fido.AssertRequest{
			RPID: s.RPID, CredID: s.CredID, Salt: fido.PRFSalt(s.PRFInput), PIN: pin,
		})
		if err != nil {
			last = err
			if fido.Fallback(err) {
				continue
			}
			return nil, s, err
		}
		m, err := h.Unwrap(s.ID, out)
		out.Destroy()
		if err != nil {
			return nil, s, err
		}
		return m, s, nil
	}
	return nil, nil, last
}

func (a *App) unwrapPhrase(j journal.Writer, name string, h *keyslot.Header) (*secret.Buffer, *keyslot.Slot, error) {
	slots := h.SlotsOf(keyslot.KindPhrase)
	if len(slots) == 0 {
		return nil, nil, errors.New("header has no phrase slot")
	}
	s := slots[0]
	if err := j.Write(journal.Entry{Event: journal.OpenRequest, Place: name, Slot: s.Label}); err != nil {
		return nil, s, fmt.Errorf("journal: %w", err)
	}
	e, err := a.readPhrase()
	if err != nil {
		return nil, s, err
	}
	defer e.Destroy()
	m, err := h.Unwrap(s.ID, e)
	return m, s, err
}
