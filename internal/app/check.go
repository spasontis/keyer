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
	// Key is a key label from the key list; empty means the first one.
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
	key, err := pickKey(keys, label)
	if err != nil {
		return err
	}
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
