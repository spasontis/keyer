package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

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
	// closePlace closes one place and every open place above its level:
	// clients, services, holders, the vault and the SSH sockets from their
	// settings. The SSH agent and the screen are not touched.
	closePlace closeMode = iota
	// closeAll closes everything, plus the sockets of machine.json,
	// ssh-add -D and screen lock.
	closeAll
	// closeStartup runs at watcher start: everything and the sockets of
	// machine.json, but the screen and the agent only if some vault was not
	// locked.
	closeStartup
)

// Close implements keyer close [all|<place>]. Empty means all. A single
// place also closes every open place with a higher sensitivity level.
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
		_, err := a.closePlaces(ctx, l, lerr, "", closeAll, "keyer close all", j)
		return err
	}
	if err := config.ValidPlace(target); err != nil {
		return err
	}
	if lerr != nil {
		return lerr
	}
	_, err := a.closePlaces(ctx, l, nil, target, closePlace, "keyer close "+target, j)
	return err
}

// closeEverything is the close run by the watcher.
func (a *App) closeEverything(ctx context.Context, reason string, startup bool, j journal.Writer) error {
	l, lerr := a.layout()
	mode := closeAll
	if startup {
		mode = closeStartup
	}
	_, err := a.closePlaces(ctx, l, lerr, "", mode, reason, j)
	return err
}

// closeTimed is the close of one place run by a watcher timer (max_open,
// idle_close): the place and every open place above its level. A place
// already confirmed closed (keyer close) is not closed again and causes no
// cascade. Returns the places of the plan.
func (a *App) closeTimed(ctx context.Context, name, reason string, j journal.Writer) ([]string, error) {
	l, err := a.layout()
	if err != nil {
		return nil, errors.Join(err, watch.ErrUnconfirmed)
	}
	if p, _, err := a.placeWithHeader(l, name); err == nil {
		if st, serr := p.v.State(ctx); serr == nil && st == vault.StateClosed {
			return []string{name}, nil
		}
	}
	return a.closePlaces(ctx, l, nil, name, closePlace, reason, j)
}

// Plan ranks: an open place has its level; a place whose level is unknown
// (state unknown, settings not read) ranks above every level and closes
// first; a closed vault ranks last.
const (
	rankClosed  = -1
	rankUnknown = config.MaxLevel + 1
)

// planned is one place of a close plan.
type planned struct {
	name string
	rank int
	// open means the vault is not confirmed closed.
	open bool
	p    *place
	s    *config.Settings
}

// cascadeOf returns the places a close of target also closes: open, with a
// rank strictly above the level of target. The level of target counts as 0
// when it is unknown or the vault is closed: more places close, not fewer.
func cascadeOf(ps []planned, target string) []planned {
	level := 0
	for _, p := range ps {
		if p.name == target && p.rank >= 0 && p.rank <= config.MaxLevel {
			level = p.rank
		}
	}
	var out []planned
	for _, p := range ps {
		if p.name != target && p.open && p.rank > level {
			out = append(out, p)
		}
	}
	return out
}

// groupByRank orders places by descending rank, ties by name, and splits
// them into groups of one rank.
func groupByRank(ps []planned) [][]planned {
	s := append([]planned(nil), ps...)
	sort.SliceStable(s, func(i, j int) bool {
		if s[i].rank != s[j].rank {
			return s[i].rank > s[j].rank
		}
		return s[i].name < s[j].name
	})
	var out [][]planned
	for i, p := range s {
		if i == 0 || p.rank != s[i-1].rank {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], p)
	}
	return out
}

// closePlaces builds the plan and executes it. Planning errors do not stop
// the close: whatever is known is closed. target empty means all places;
// otherwise target and the places above its level. Returns the places of
// the plan.
func (a *App) closePlaces(ctx context.Context, l config.Layout, lerr error, target string, mode closeMode, reason string, j journal.Writer) ([]string, error) {
	var errs []error
	// Places not read means close not confirmed: the watcher retries.
	unconfirmed := false
	var names []string
	if lerr != nil {
		errs = append(errs, lerr)
		unconfirmed = true
	} else {
		ps, err := l.Places()
		if err != nil {
			errs = append(errs, err)
			unconfirmed = true
		}
		names = ps
		if target != "" && !slices.Contains(names, target) {
			names = append(names, target)
		}
	}
	var all []planned
	for _, n := range names {
		if pl, ok := a.planPlace(ctx, l, n, &errs); ok {
			all = append(all, pl)
		}
	}
	sel := all
	if target != "" {
		sel = nil
		for _, p := range all {
			if p.name == target {
				sel = append(sel, p)
			}
		}
		cascade := cascadeOf(all, target)
		if len(cascade) > 0 {
			var cn []string
			for _, p := range cascade {
				cn = append(cn, p.name)
				// Place names only: levels are settings data.
				_ = j.Write(journal.Entry{Event: journal.CloseCascade, Place: p.name, Detail: "cascade from " + target + "; " + reason})
			}
			a.say("ok: closing %s too: level above %s", strings.Join(cn, ", "), target)
			sel = append(sel, cascade...)
		}
	}
	plan := closer.Plan{Reason: reason}
	anyOpen := false
	var out []string
	for _, g := range groupByRank(sel) {
		var cg closer.Group
		for _, p := range g {
			anyOpen = anyOpen || p.open
			out = append(out, p.name)
			if s := p.s; s != nil {
				for _, c := range s.Clients {
					cg.Clients = append(cg.Clients, c.MatchPaths()...)
				}
				for _, sv := range s.Services {
					cg.Services = append(cg.Services, closer.Service{Name: sv.Name, Stop: sv.Stop, Match: sv.Match})
				}
				if s.SSH.ControlDir != "" {
					plan.SSHControlDirs = append(plan.SSHControlDirs, s.SSH.ControlDir)
				}
				plan.LockFirst = plan.LockFirst || s.LockFirst
			}
			cg.Vaults = append(cg.Vaults, p.p.v)
		}
		plan.Groups = append(plan.Groups, cg)
	}
	switch mode {
	case closeAll:
		plan.AgentClear, plan.LockScreen = true, true
	case closeStartup:
		plan.AgentClear, plan.LockScreen = anyOpen, anyOpen
	}
	if mode != closePlace && lerr == nil {
		// The GnuPG home outside the vaults (keyer gpg open without a
		// place) is tied to the key, not to a place.
		plan.GPGHomes = append(plan.GPGHomes, sessionGPGHome(l))
		// Sockets of this machine close with everything even when no place
		// is open. An unreadable machine.json leaves them open: not confirmed.
		if m, err := config.LoadMachine(l.Machine()); err != nil {
			errs = append(errs, err)
			unconfirmed = true
		} else if d := m.SSH.ControlDir; d != "" && !slices.Contains(plan.SSHControlDirs, d) {
			plan.SSHControlDirs = append(plan.SSHControlDirs, d)
		}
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
	return out, errors.Join(errs...)
}

// planPlace reads the state of a place and, for an open vault, its
// settings. ok is false when the place has no vault to close.
func (a *App) planPlace(ctx context.Context, l config.Layout, n string, errs *[]error) (planned, bool) {
	p, h, err := a.placeWithHeader(l, n)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %w", n, err))
		if p == nil {
			// Header missing or not parsed: the vault is closed anyway.
			pp, perr := a.place(l, n, a.P.Backend())
			if perr != nil {
				*errs = append(*errs, perr)
			}
			if pp == nil {
				return planned{}, false
			}
			p = pp
		}
	}
	pl := planned{name: n, rank: rankUnknown, open: true, p: p}
	st, serr := p.v.State(ctx)
	if serr == nil && st == vault.StateClosed {
		pl.rank, pl.open = rankClosed, false
	}
	if serr == nil && st == vault.StateOpen {
		if s := a.loadSettings(p, h, errs); s != nil {
			pl.s, pl.rank = s, s.Level
		}
	}
	return pl, true
}

// loadSettings reads the settings of an open vault after checking its
// vault label.
func (a *App) loadSettings(p *place, h *keyslot.Header, errs *[]error) *config.Settings {
	if h != nil {
		if err := vault.CheckID(p.v.MountPoint(), h.VaultID); err != nil {
			*errs = append(*errs, fmt.Errorf("%s: %w", p.spec.Place, err))
			return nil
		}
	}
	s, err := config.LoadSettings(vault.SettingsPath(p.v.MountPoint()))
	// A vault right after init has no settings.json: no clients to stop, as
	// openSettings reads it. The close is complete, so this is not an error.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: settings: %w", p.spec.Place, err))
		return nil
	}
	return s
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
