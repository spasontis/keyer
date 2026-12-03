package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
)

// askTimeout bounds one call to the watcher about a touch request: the
// panel is a convenience, the key request does not wait for it.
const askTimeout = time.Second

// touchAsk is a touch request registered with the watcher for the request
// panel. A nil *touchAsk does nothing: without a watcher the request is not
// shown, the key request goes on.
type touchAsk struct {
	cl *ipc.Client
	id uint64
}

func (a *App) getenv(k string) string {
	if a.Getenv != nil {
		return a.Getenv(k)
	}
	return os.Getenv(k)
}

// source names who asks for the touch: an agent (Claude Code sets
// CLAUDECODE=1 in its commands), a terminal or another process, and the
// working directory name. It is the requester's own word: a process of the
// same user can write anything here, the panel shows it as a hint.
func (a *App) source() string {
	who := "process"
	switch {
	case a.getenv("CLAUDECODE") == "1":
		who = "agent"
	case a.isTerminal(a.In) && a.isTerminal(a.Out) && a.isTerminal(a.Err):
		who = "terminal"
	}
	if wd, err := os.Getwd(); err == nil {
		if b := filepath.Base(wd); b != "" && b != string(filepath.Separator) && b != "." {
			who += " · " + b
		}
	}
	return who
}

// beginAsk registers a pending request. shown reports that at least one
// panel shows it; otherwise the caller falls back to a notification.
func (a *App) beginAsk(ctx context.Context, subject, source string) (t *touchAsk, shown bool) {
	l, err := a.layout()
	if err != nil {
		return nil, false
	}
	cl, err := a.watcher(l)
	if err != nil {
		return nil, false
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), askTimeout)
	defer cancel()
	resp, err := cl.Call(cctx, ipc.Request{Op: ipc.OpAsk, Ask: &ipc.Ask{Subject: subject, Source: source}})
	if err != nil || resp.Ask == nil {
		return nil, false
	}
	return &touchAsk{cl: cl, id: resp.Ask.ID}, resp.Followers > 0
}

// attachAsk returns the registered request id for updates from another
// process (keyer ssh after keyer askpass); nil without the watcher or id.
func (a *App) attachAsk(id uint64) *touchAsk {
	if id == 0 {
		return nil
	}
	l, err := a.layout()
	if err != nil {
		return nil
	}
	cl, err := a.watcher(l)
	if err != nil {
		return nil
	}
	return &touchAsk{cl: cl, id: id}
}

// update reports a state; errors are dropped, as in beginAsk.
func (t *touchAsk) update(state string, left int) {
	if t == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
	defer cancel()
	_, _ = t.cl.Call(ctx, ipc.Request{Op: ipc.OpAskState, Ask: &ipc.Ask{ID: t.id, State: state, Left: left}})
}

// finish reports the result of the key request.
func (t *touchAsk) finish(err error) {
	t.update(askState(err), 0)
}

// askState maps a key request result to the state the panel shows.
func askState(err error) string {
	switch {
	case err == nil:
		return ipc.AskOK
	case errors.Is(err, fido.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return ipc.AskTimeout
	case errors.Is(err, fido.ErrUVBlocked), errors.Is(err, fido.ErrUVRequired), errors.Is(err, fido.ErrPINRequired):
		return ipc.AskPIN
	}
	return ipc.AskFailed
}
