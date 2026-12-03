package app

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
)

// follow connects a panel and returns its stream of requests.
func (e *env) follow() <-chan ipc.Ask {
	e.t.Helper()
	cl, err := e.a.watcher(e.p.layout)
	if err != nil {
		e.t.Fatal(err)
	}
	ch := make(chan ipc.Ask, 16)
	ctx, cancel := context.WithCancel(context.Background())
	e.t.Cleanup(cancel)
	go func() {
		_ = cl.Follow(ctx, func(r ipc.Response) error {
			ch <- *r.Ask
			return nil
		})
	}()
	// Follow is ready once the watcher counts the panel.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r, err := cl.Call(context.Background(), ipc.Request{Op: ipc.OpAsk, Ask: &ipc.Ask{Subject: "probe"}})
		if err == nil && r.Followers > 0 {
			_, _ = cl.Call(context.Background(), ipc.Request{Op: ipc.OpAskState, Ask: &ipc.Ask{ID: r.Ask.ID, State: ipc.AskOK}})
			for a := range ch {
				if a.ID == r.Ask.ID && a.State == ipc.AskOK {
					return ch
				}
			}
		}
		if err == nil {
			_, _ = cl.Call(context.Background(), ipc.Request{Op: ipc.OpAskState, Ask: &ipc.Ask{ID: r.Ask.ID, State: ipc.AskOK}})
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.t.Fatal("panel not connected")
	return nil
}

func next(t *testing.T, ch <-chan ipc.Ask) ipc.Ask {
	t.Helper()
	select {
	case a := <-ch:
		return a
	case <-time.After(3 * time.Second):
		t.Fatal("no request change")
	}
	return ipc.Ask{}
}

func TestPanelShowsOpenTouch(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	pr := &fakePrompter{}
	e.p.prompt = pr
	e.a.Terminal = func(any) bool { return false }
	e.a.Getenv = func(k string) string {
		if k == "CLAUDECODE" {
			return "1"
		}
		return ""
	}
	ch := e.follow()
	ctx := ctxT(t)

	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	a := next(t, ch)
	if a.State != ipc.AskPending || a.Subject != "sessions" || len(a.Source) < 5 || a.Source[:5] != "agent" {
		t.Fatalf("%+v", a)
	}
	if b := next(t, ch); b.ID != a.ID || b.State != ipc.AskOK {
		t.Fatalf("%+v", b)
	}
	// The panel showed the request: no notification on top.
	if pr.count() != 0 {
		t.Fatalf("notification next to the panel: %v", pr.texts)
	}

	// A key without the credential: the panel gets the failure.
	e.must(e.a.Close(ctx, "sessions"))
	e.p.auth.insert("dev2")
	if err := e.a.Open(ctx, "sessions", OpenOptions{}); err == nil {
		t.Fatal("foreign key opened")
	}
	a = next(t, ch)
	if b := next(t, ch); b.ID != a.ID || b.State != ipc.AskFailed {
		t.Fatalf("%+v", b)
	}
}

func TestAskState(t *testing.T) {
	cases := map[string]error{
		ipc.AskOK:      nil,
		ipc.AskTimeout: &fido.Error{Code: "FIDO_ERR_USER_ACTION_TIMEOUT", Err: fido.ErrTimeout},
		ipc.AskPIN:     &fido.Error{Code: "FIDO_ERR_UV_BLOCKED", Err: fido.ErrUVBlocked},
		ipc.AskFailed:  errors.New("mount failed"),
	}
	for want, err := range cases {
		if got := askState(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
}

// check has no card of its own: withCard gives it one, the miss and the
// repeat land on the same card, and the result ends it.
func TestPanelShowsCheckTouch(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	e.a.TouchPause = time.Millisecond
	ch := e.follow()
	ctx := ctxT(t)
	e.p.auth.uvMisses = 1
	// Other check items fail in the fake environment; the touch is what counts.
	_ = e.a.Check(ctx, CheckOptions{Touch: true, Key: "key-1"})
	a := next(t, ch)
	if a.State != ipc.AskPending || a.Subject != "check key-1" {
		t.Fatalf("%+v", a)
	}
	for _, want := range []string{ipc.AskMiss, ipc.AskPending, ipc.AskOK} {
		if b := next(t, ch); b.ID != a.ID || b.State != want {
			t.Fatalf("want %s on card %d: %+v", want, a.ID, b)
		}
	}
	// open keeps its own card: one card per open, not two.
	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	o := next(t, ch)
	if o.Subject != "sessions" {
		t.Fatalf("%+v", o)
	}
	if b := next(t, ch); b.ID != o.ID || b.State != ipc.AskOK {
		t.Fatalf("second card in open: %+v", b)
	}
}

// A request queued behind another key request shows a queued card, not a
// touch request, and turns pending when the key is free.
func TestQueuedCardPendingAgain(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	ch := e.follow()
	ctx := ctxT(t)
	first := e.a.lockKey(ctx)
	if first == nil {
		t.Fatal("lock not taken")
	}
	b := &App{P: e.a.P, Err: &bytes.Buffer{}}
	b.asking, _ = b.beginAsk(ctx, "queued", "agent")
	a := next(t, ch)
	if a.State != ipc.AskPending || a.Subject != "queued" {
		t.Fatalf("%+v", a)
	}
	got := make(chan *keyLock, 1)
	go func() { got <- b.lockKey(ctx) }()
	if q := next(t, ch); q.ID != a.ID || q.State != ipc.AskQueued {
		t.Fatalf("waiting card not queued: %+v", q)
	}
	time.Sleep(300 * time.Millisecond)
	first.release()
	k := <-got
	if k == nil {
		t.Fatal("queued holder got nothing")
	}
	k.release()
	if c := next(t, ch); c.ID != a.ID || c.State != ipc.AskPending {
		t.Fatalf("no fresh pending after the queue: %+v", c)
	}
}
