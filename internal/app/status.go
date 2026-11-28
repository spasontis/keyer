package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/vault"
)

// Status implements keyer status: watcher, key, vaults.
func (a *App) Status(ctx context.Context) error {
	l, err := a.layout()
	if err != nil {
		return err
	}
	w := "not responding"
	if wc, err := a.watcher(l); err != nil {
		w = "error: " + err.Error()
	} else if st, err := wc.Call(ctx, ipc.Request{Op: ipc.OpStatus}); errors.Is(err, ipc.ErrNoWatcher) {
		w = err.Error()
	} else if err != nil {
		w = "error: " + err.Error()
	} else {
		switch {
		case !st.Healthy:
			w = "poll FAILED"
		case st.KeyPresent:
			w = "running, key inserted"
		default:
			w = "running, no key"
		}
		if st.CloseFailed {
			w += "; error: close not confirmed, retrying"
		}
	}
	fmt.Fprintf(a.Out, "watcher: %s\n", w)
	names, err := l.Places()
	if err != nil {
		return err
	}
	if len(names) == 0 {
		fmt.Fprintln(a.Out, "no vaults")
	}
	for _, n := range names {
		p, h, err := a.placeWithHeader(l, n)
		if err != nil {
			fmt.Fprintf(a.Out, "%s: error: %v\n", n, err)
			continue
		}
		st, serr := p.v.State(ctx)
		line := fmt.Sprintf("%s: %s, backend %s, slots %d", n, st, h.Backend, len(h.Slots))
		if serr != nil {
			line += ", error: " + serr.Error()
		}
		if st == vault.StateOpen {
			if err := vault.CheckID(p.v.MountPoint(), h.VaultID); err != nil {
				line += ", WARNING: " + err.Error()
			}
		}
		if pc, ok := p.v.(vault.PointChecker); ok && st == vault.StateClosed {
			if err := pc.CheckClosedPoint(); err != nil {
				line += ", WARNING: " + err.Error() + "; keyer close " + n + " restores mode 0500"
			}
		}
		fmt.Fprintln(a.Out, line)
	}
	fmt.Fprintf(a.Out, "journal: %s\n", l.Journal())
	return nil
}
