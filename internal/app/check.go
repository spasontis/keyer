package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/platform"
	"github.com/spasontis/keyer/internal/vault"
)

// CheckInput is the PRF input of the assertion check. It is the same on all
// machines: the output digest is compared across Linux, macOS and Windows.
var CheckInput = []byte("keyer/check/v1")

// CheckOptions holds the keyer check parameters.
type CheckOptions struct {
	// Touch requests hmac-secret from the key (touch).
	Touch bool
	// Key is a key label: a key with a credential ID in the key list
	// selects that credential; anything else, and an empty label with a
	// resident key or no key in the list, asks the resident credential of
	// the inserted key (pickTarget).
	Key string
}

// Check implements keyer check: read-only checks, nothing written to the key.
// The output digest is the first 12 hex characters of SHA-256; the output
// itself is not printed.
func (a *App) Check(ctx context.Context, o CheckOptions) error {
	var failed []string
	report := func(what string, err error, ok string) {
		if err != nil {
			failed = append(failed, what)
			fmt.Fprintf(a.Out, "ERROR   %s: %v\n", what, err)
			return
		}
		fmt.Fprintf(a.Out, "OK      %s: %s\n", what, ok)
	}
	report("process hardening", a.P.Harden(), "core dumps and debugging disabled, secret memory locked")
	if au, ok := a.P.(platform.Auditor); ok {
		for _, f := range au.Audit(ctx) {
			if f.Warn != "" {
				fmt.Fprintf(a.Out, "WARNING %s: %s\n", f.What, f.Warn)
				continue
			}
			report(f.What, f.Err, f.OK)
		}
	}

	l, err := a.layout()
	report("directories", err, "data "+l.Data)
	if err != nil {
		return errors.New("check failed: directories")
	}
	j, closeJ, err := a.journal(l)
	report("journal", err, l.Journal())
	if err != nil {
		// Without a journal the key is not queried: every write fails.
		j, closeJ = &journal.Memory{Err: err}, func() {}
	}
	defer closeJ()

	keys, kerr := config.LoadKeyList(l.Keys())
	if kerr == nil {
		report("key list", nil, fmt.Sprintf("%d", len(keys.Keys)))
	} else {
		report("key list", kerr, "")
		keys = &config.KeyList{Format: config.SettingsFormat}
	}

	ids, iderr := keys.IDs()
	src := "keys.json"
	if len(keys.Devices) == 0 && len(keys.USBIDs) == 0 {
		src = "built-in default"
	}
	report("device list", iderr, fmt.Sprintf("%s, USB IDs %d", src, len(ids)))

	auth, aerr := a.authenticator(keys)
	if aerr == nil {
		devs, err := auth.Devices(ctx)
		if err == nil && len(devs) == 0 {
			err = fido.ErrNoDevice
		}
		report("FIDO2 key ("+auth.Name()+")", err, fmt.Sprintf("devices %d", len(devs)))
	} else {
		report("FIDO2 key", aerr, "")
	}

	if v, err := a.P.Vault(vault.Spec{Place: "check", Root: l.Data, Backend: a.P.Backend()}); err != nil {
		report("vault backend", err, "")
	} else if pr, ok := v.(vault.Prober); ok {
		report("vault backend "+a.P.Backend(), pr.Probe(ctx), "available")
	} else {
		report("vault backend "+a.P.Backend(), errors.New("check not supported"), "")
	}

	if names, err := l.Places(); err == nil {
		for _, n := range names {
			p, _, err := a.placeWithHeader(l, n)
			if err != nil || p == nil {
				continue
			}
			if pc, ok := p.v.(vault.PointChecker); ok {
				if err := pc.CheckClosedPoint(); err != nil {
					fmt.Fprintf(a.Out, "WARNING mount point %s: %v; keyer close %s restores mode 0500\n", n, err, n)
				}
			}
		}
	}

	if pres, err := a.P.Presence(); err != nil {
		report("key poll", err, "")
	} else {
		present, err := pres.Present(ctx, ids)
		if err == nil && !present {
			err = fido.ErrNoDevice
		}
		report("key poll", err, "key inserted")
	}

	if wc, err := a.watcher(l); err != nil {
		report("watcher", err, "")
	} else if st, err := wc.Call(ctx, ipc.Request{Op: ipc.OpStatus}); err != nil {
		report("watcher", err, "")
	} else {
		report("watcher", nil, fmt.Sprintf("poll %v, key %v", st.Healthy, st.KeyPresent))
	}

	if o.Touch {
		err := a.checkTouch(ctx, j, auth, aerr, keys, o.Key)
		if err != nil {
			report("hmac-secret assertion", err, "")
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("check failed, items with errors: %d", len(failed))
	}
	return nil
}

func (a *App) checkTouch(ctx context.Context, j journal.Writer, auth fido.Authenticator, aerr error, keys *config.KeyList, label string) error {
	if aerr != nil {
		return aerr
	}
	t := pickTarget(keys, label)
	if t.legacy == nil {
		return a.checkResident(ctx, j, auth, keys, t)
	}
	key := t.legacy
	a.say("Touch key \"%s\"", key.Label)
	out, err := a.requestHMAC(ctx, j, journal.CheckRequest, "", auth, key.Label, fido.AssertRequest{
		RPID: key.RPID, CredID: key.CredID, Salt: fido.PRFSalt(CheckInput),
	})
	if err != nil {
		_ = j.Write(journal.Entry{Event: journal.CheckResult, Slot: key.Label, Result: journal.ResultError, Detail: err.Error()})
		return err
	}
	sum := sha256.Sum256(out.Bytes())
	out.Destroy()
	fp := hex.EncodeToString(sum[:6])
	_ = j.Write(journal.Entry{Event: journal.CheckResult, Slot: key.Label, Cred: credTag(key.CredID), Result: journal.ResultOK})
	fmt.Fprintf(a.Out, "OK      hmac-secret assertion \"%s\": digest %s\n", key.Label, fp)
	return nil
}

// checkResident asks the resident credential for the check output. The
// digest differs from that of a non-resident credential on the same key:
// they are different credentials.
func (a *App) checkResident(ctx context.Context, j journal.Writer, auth fido.Authenticator, keys *config.KeyList, t target) error {
	a.say("Touch key")
	d, err := a.requestResident(ctx, j, journal.CheckRequest, "", auth, t.label, fido.PRFSalt(CheckInput), nil, false, t.accept())
	if errors.Is(err, fido.ErrNotAccepted) {
		err = fmt.Errorf("the key that answered is not %q", t.label)
	}
	if err != nil {
		if errors.Is(err, fido.ErrNoCredentials) && len(keys.Keys) > 0 {
			err = fmt.Errorf("%w: for a key with a credential ID use --key <label>", err)
		}
		_ = j.Write(journal.Entry{Event: journal.CheckResult, Slot: t.label, Result: journal.ResultError, Detail: err.Error()})
		return err
	}
	sum := sha256.Sum256(d.HMAC.Bytes())
	d.HMAC.Destroy()
	tag := userTag(d.UserID)
	if t.userID != nil && string(t.userID) != string(d.UserID) {
		err := fmt.Errorf("the inserted key is not %q (user %s)", t.label, tag)
		_ = j.Write(journal.Entry{Event: journal.CheckResult, Slot: t.label, Cred: tag, Result: journal.ResultError, Detail: err.Error()})
		return err
	}
	name := "resident, user " + tag
	if k, ok := keys.ByUserID(d.UserID); ok {
		name = fmt.Sprintf("%q, %s", k.Label, name)
	}
	_ = j.Write(journal.Entry{Event: journal.CheckResult, Slot: t.label, Cred: tag, Result: journal.ResultOK})
	fmt.Fprintf(a.Out, "OK      hmac-secret assertion (%s): digest %s\n", name, hex.EncodeToString(sum[:6]))
	return nil
}
