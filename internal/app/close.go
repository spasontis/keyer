package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/watch"
)

// closeMode is the close scope.
type closeMode int

const (
	// closePlace closes one place: clients, services, holders, the vault and
	// the SSH sockets from its settings. The SSH agent and the screen are not
	// touched.
	closePlace closeMode = iota
	// closeAll closes everything, plus ssh-add -D and screen lock.
	closeAll
	// closeStartup runs at watcher start: everything, but the screen and the
	// agent only if some vault was not locked.
	closeStartup
)

// Close implements keyer close [all|<place>]. Empty means all.
func (a *App) Close(ctx context.Context, target string) error {
	l, lerr := a.layout()
	var j journal.Writer = journal.Discard{}
	if lerr == nil {
		if jj, closeJ, err := a.journal(l); err == nil {
			j = jj
			defer closeJ()
		} else {
			a.say("error: %v; closing without a journal", err)
		}
	}
	if target == "" || config.IsAll(target) {
		return a.closePlaces(ctx, l, lerr, nil, closeAll, "keyer close all", j)
	}
	if err := config.ValidPlace(target); err != nil {
		return err
	}
	if lerr != nil {
		return lerr
	}
	return a.closePlaces(ctx, l, nil, []string{target}, closePlace, "keyer close "+target, j)
}

// closeEverything is the close run by the watcher.
func (a *App) closeEverything(ctx context.Context, reason string, startup bool, j journal.Writer) error {
	l, lerr := a.layout()
	mode := closeAll
	if startup {
		mode = closeStartup
	}
	return a.closePlaces(ctx, l, lerr, nil, mode, reason, j)
}

// closePlaces builds the plan and executes it. Planning errors do not stop
// the close: whatever is known is closed.
func (a *App) closePlaces(ctx context.Context, l config.Layout, lerr error, names []string, mode closeMode, reason string, j journal.Writer) error {
	var errs []error
	// Places not read means close not confirmed: the watcher retries.
	unconfirmed := false
	if lerr != nil {
		errs = append(errs, lerr)
		unconfirmed = true
	} else if names == nil {
		ps, err := l.Places()
		if err != nil {
			errs = append(errs, err)
			unconfirmed = true
		}
		names = ps
	}
	plan := closer.Plan{Reason: reason}
	anyOpen := false
	for _, n := range names {
		p, h, err := a.placeWithHeader(l, n)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
			if p == nil {
				// Header missing or not parsed: the vault is closed anyway.
				pp, perr := a.place(l, n, a.P.Backend())
				if perr != nil {
					errs = append(errs, perr)
				}
				if pp == nil {
					continue
				}
				p = pp
			}
		}
		st, serr := p.v.State(ctx)
		if serr != nil || st != vault.StateClosed {
			anyOpen = true
		}
		if serr == nil && st == vault.StateOpen {
			a.addSettings(&plan, p, h, &errs)
		}
		plan.Vaults = append(plan.Vaults, p.v)
	}
	switch mode {
	case closeAll:
		plan.AgentClear, plan.LockScreen = true, true
	case closeStartup:
		plan.AgentClear, plan.LockScreen = anyOpen, anyOpen
	}
	c := a.closer(j)
	rep := c.Close(ctx, plan)
	if len(rep.Failed) > 0 {
		a.say("error: vault did not confirm close (FAILED): %v", rep.Failed)
		unconfirmed = true
	}
	if err := rep.Err(); err != nil {
		errs = append(errs, err)
	}
	if unconfirmed {
		errs = append(errs, watch.ErrUnconfirmed)
	}
	return errors.Join(errs...)
}

// addSettings reads the settings of an open vault and adds its clients,
// services and SSH directory to the plan.
func (a *App) addSettings(plan *closer.Plan, p *place, h *keyslot.Header, errs *[]error) {
	if h != nil {
		if err := vault.CheckID(p.v.MountPoint(), h.VaultID); err != nil {
			*errs = append(*errs, fmt.Errorf("%s: %w", p.spec.Place, err))
			return
		}
	}
	s, err := config.LoadSettings(vault.SettingsPath(p.v.MountPoint()))
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: settings: %w", p.spec.Place, err))
		return
	}
	for _, c := range s.Clients {
		plan.Clients = append(plan.Clients, c.MatchPaths()...)
	}
	for _, sv := range s.Services {
		plan.Services = append(plan.Services, closer.Service{Name: sv.Name, Stop: sv.Stop, Match: sv.Match})
	}
	if s.SSH.ControlDir != "" {
		plan.SSHControlDirs = append(plan.SSHControlDirs, s.SSH.ControlDir)
	}
	plan.LockFirst = plan.LockFirst || s.LockFirst
}

func (a *App) closer(j journal.Writer) *closer.Closer {
	c := &closer.Closer{Runner: a.P.Runner(), Tools: a.P.Tools(), Journal: j, Log: a.Err}
	if pr, err := a.P.Procs(); err == nil {
		c.Procs = pr
	}
	if lk, err := a.P.Locker(); err == nil {
		c.Locker = lk
	}
	return c
}
