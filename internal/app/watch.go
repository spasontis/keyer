package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/spasontis/keyer/internal/asks"
	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/watch"
)

// Watch runs the watcher service. Any setup error closes everything and
// returns the error: without a watcher open refuses.
func (a *App) Watch(ctx context.Context) error {
	return a.watch(ctx, nil)
}

// watch takes ready, called once the socket is listening (tests).
func (a *App) watch(ctx context.Context, ready func(*watch.Watcher)) error {
	var j journal.Writer = journal.Discard{}
	failClosed := func(err error) error {
		if cerr := a.closeEverything(context.Background(), "watch-fail", false, j); cerr != nil {
			a.say("error: close: %v", cerr)
		}
		return err
	}
	l, err := a.layout()
	if err != nil {
		return failClosed(err)
	}
	if err := l.EnsureDirs(); err != nil {
		return failClosed(err)
	}
	jj, closeJ, err := a.journal(l)
	if err != nil {
		return failClosed(err)
	}
	defer closeJ()
	j = jj

	keys, err := config.LoadKeyList(l.Keys())
	if err != nil {
		return failClosed(err)
	}
	ids, err := keys.IDs()
	if err != nil {
		return failClosed(err)
	}
	pres, err := a.P.Presence()
	if err != nil {
		return failClosed(err)
	}
	notif, err := a.P.Notifier()
	if err != nil {
		return failClosed(err)
	}
	pinger, err := a.P.Pinger()
	if err != nil {
		return failClosed(err)
	}
	guard, err := a.P.IPC()
	if err != nil {
		return failClosed(err)
	}

	w := &watch.Watcher{
		Presence: pres, Notifier: notif, Pinger: pinger, IDs: ids,
		Journal: j, Log: a.Err,
		Close: func(ctx context.Context, reason string) error {
			return a.closeEverything(ctx, reason, reason == "watch-start", j)
		},
		ClosePlace: func(ctx context.Context, place, reason string) ([]string, error) {
			return a.closeTimed(ctx, place, reason, j)
		},
	}
	// Without idle time idle_close is off; the watcher warns per place.
	if idle, err := a.P.Idle(); err == nil {
		w.Idle = idle
	} else {
		w.Idle = unavailableIdle{err}
	}
	// Touch requests for the request panel: names only, kept apart from the
	// place state, so a failure here leaves opening and closing as they are.
	// Every request and state change goes to the journal too: the panel
	// keeps nothing, and a burst of requests must be traceable afterwards.
	broker := asks.Broker{Log: func(k ipc.Ask) {
		e := journal.Entry{Event: journal.TouchAsk, Ask: k.ID, Subject: k.Subject, Source: k.Source, State: k.State}
		if k.Left > 0 {
			e.Detail = fmt.Sprintf("attempts left %d", k.Left)
		}
		_ = j.Write(e)
	}}
	srv := &ipc.Server{Path: l.Socket(), Guard: guard, Follow: func(ctx context.Context, send func(ipc.Response) error) {
		followAsks(ctx, &broker, send)
	}, Handler: ipc.HandlerFunc(func(ctx context.Context, req ipc.Request) ipc.Response {
		switch req.Op {
		case ipc.OpAsk, ipc.OpAskState:
			return handleAsk(&broker, req)
		}
		st := w.Status()
		resp := ipc.Response{OK: true, Healthy: st.Healthy, KeyPresent: st.KeyPresent, Registered: st.Registered, CloseFailed: st.CloseFailed}
		switch req.Op {
		case ipc.OpPing, ipc.OpStatus:
		case ipc.OpRegister:
			if err := a.checkRegister(ctx, l, req); err != nil {
				return ipc.Response{Error: err.Error()}
			}
			if err := w.Register(watch.Registration{
				Place: req.Place, Fresh: req.Fresh,
				MaxOpen:   time.Duration(req.MaxOpen) * time.Minute,
				IdleClose: time.Duration(req.IdleClose) * time.Minute,
			}); err != nil {
				return ipc.Response{Error: err.Error()}
			}
			resp.Registered = w.Status().Registered
		default:
			return ipc.Response{Error: fmt.Sprintf("unknown operation %q", req.Op)}
		}
		return resp
	})}
	if err := srv.Listen(); err != nil {
		return failClosed(fmt.Errorf("watcher socket: %w", err))
	}
	defer srv.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()
	if ready != nil {
		ready(w)
	}
	runErr := make(chan error, 1)
	go func() { runErr <- w.Run(ctx) }()

	select {
	case err := <-runErr:
		cancel()
		return err
	case err := <-serveErr:
		// The socket failed: open is no longer checked, so everything is closed.
		cancel()
		rerr := <-runErr
		if err == nil {
			err = errors.New("watcher socket closed")
		}
		return errors.Join(fmt.Errorf("watcher socket: %w", err), rerr)
	}
}

// handleAsk serves OpAsk and OpAskState.
func handleAsk(b *asks.Broker, req ipc.Request) ipc.Response {
	if req.Ask == nil {
		return ipc.Response{Error: "no request"}
	}
	if req.Op == ipc.OpAsk {
		a, n, err := b.Begin(*req.Ask)
		if err != nil {
			return ipc.Response{Error: err.Error()}
		}
		return ipc.Response{OK: true, Ask: &a, Followers: n}
	}
	if err := b.Update(*req.Ask); err != nil {
		return ipc.Response{Error: err.Error()}
	}
	return ipc.Response{OK: true, Followers: b.Followers()}
}

// followAsks streams the pending requests, then every change.
func followAsks(ctx context.Context, b *asks.Broker, send func(ipc.Response) error) {
	snap, ch, cancel := b.Subscribe()
	defer cancel()
	for i := range snap {
		if send(ipc.Response{OK: true, Ask: &snap[i]}) != nil {
			return
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case a, ok := <-ch:
			if !ok {
				return
			}
			if send(ipc.Response{OK: true, Ask: &a}) != nil {
				return
			}
		}
	}
}

// ErrForeignPlace means the place of the open command differs from the place the watcher sees.
var ErrForeignPlace = errors.New("watcher cannot see this vault: command and service directories differ (XDG_DATA_HOME and similar)")

// checkRegister verifies that the requested place exists in the watcher
// layout, its root matches the open command root after resolving links, the
// header vault_id is the same, and the watcher sees the vault as open.
// Otherwise it refuses: open then closes a vault that the watcher would not
// close on key removal.
func (a *App) checkRegister(ctx context.Context, l config.Layout, req ipc.Request) error {
	if err := config.ValidPlace(req.Place); err != nil {
		return err
	}
	for _, m := range []int{req.MaxOpen, req.IdleClose} {
		if m < 0 || m > config.MaxTimerMinutes {
			return fmt.Errorf("timer %d minutes: expected 0 to %d", m, config.MaxTimerMinutes)
		}
	}
	if req.Root == "" || req.VaultID == "" {
		return fmt.Errorf("%w: request has no place root or vault_id", ErrForeignPlace)
	}
	own, err := l.PlaceRoot(req.Place)
	if err != nil {
		return err
	}
	if !samePath(own, req.Root) {
		return fmt.Errorf("%w: command has %s, service has %s", ErrForeignPlace, req.Root, own)
	}
	p, h, err := a.placeWithHeader(l, req.Place)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrForeignPlace, err)
	}
	if hex.EncodeToString(h.VaultID) != req.VaultID {
		return fmt.Errorf("%w: vault_id differs", ErrForeignPlace)
	}
	st, err := p.v.State(ctx)
	if err != nil || st != vault.StateOpen {
		return fmt.Errorf("%w: watcher sees the vault as %v", ErrForeignPlace, st)
	}
	return nil
}

// unavailableIdle reports why the platform has no idle time source.
type unavailableIdle struct{ err error }

func (u unavailableIdle) Idle(context.Context) (time.Duration, error) { return 0, u.err }

func samePath(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	if err1 != nil || err2 != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	return ra == rb
}
