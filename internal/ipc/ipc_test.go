package ipc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type guard struct{ peerErr, dirErr error }

func (g guard) CheckDir(string) error    { return g.dirErr }
func (g guard) CheckPeer(net.Conn) error { return g.peerErr }

func sockPath(t *testing.T) string {
	d, err := os.MkdirTemp("", "kipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return filepath.Join(d, "run", "watch.sock")
}

func serve(t *testing.T, path string, g Guard) {
	t.Helper()
	s := &Server{Path: path, Guard: g, Handler: HandlerFunc(func(_ context.Context, r Request) Response {
		if r.Op == OpRegister && r.Place == "" {
			return Response{Error: "no place"}
		}
		return Response{OK: true, Healthy: true, KeyPresent: true, Registered: []string{r.Place}}
	})}
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go s.Serve(ctx)
	t.Cleanup(func() { cancel(); s.Close() })
}

func TestRoundTrip(t *testing.T) {
	p := sockPath(t)
	serve(t, p, guard{})
	c := &Client{Path: p, Guard: guard{}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := c.Call(ctx, Request{Op: OpRegister, Place: "sessions"})
	if err != nil || !r.KeyPresent || r.Registered[0] != "sessions" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := c.Call(ctx, Request{Op: OpRegister}); err == nil {
		t.Fatal("server refusal did not become an error")
	}
}

func TestPeerRejected(t *testing.T) {
	p := sockPath(t)
	serve(t, p, guard{peerErr: errors.New("foreign uid")})
	c := &Client{Path: p, Guard: guard{}}
	if _, err := c.Call(context.Background(), Request{Op: OpPing}); err == nil {
		t.Fatal("foreign peer accepted")
	}
	c2 := &Client{Path: p, Guard: guard{dirErr: errors.New("directory open to others")}}
	if _, err := c2.Call(context.Background(), Request{Op: OpPing}); err == nil {
		t.Fatal("client did not check the directory")
	}
}

func TestNoGuardNoWatcher(t *testing.T) {
	p := sockPath(t)
	if err := (&Server{Path: p}).Listen(); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("server without checks: %v", err)
	}
	c := &Client{Path: p, Guard: guard{}}
	if _, err := c.Call(context.Background(), Request{Op: OpPing}); !errors.Is(err, ErrNoWatcher) {
		t.Fatalf("no watcher: %v", err)
	}
}

func TestSecondServerRefused(t *testing.T) {
	p := sockPath(t)
	serve(t, p, guard{})
	s := &Server{Path: p, Guard: guard{}, Handler: HandlerFunc(func(context.Context, Request) Response { return Response{} })}
	if err := s.Listen(); err == nil {
		t.Fatal("second watcher started")
	}
}

// A missing socket directory means "watcher not running", not an lstat error,
// even if the directory check would fail.
func TestMissingDirNoWatcher(t *testing.T) {
	p := sockPath(t)
	c := &Client{Path: p, Guard: guard{dirErr: errors.New("check must not run")}}
	_, err := c.Call(context.Background(), Request{Op: OpPing})
	if !errors.Is(err, ErrNoWatcher) {
		t.Fatalf("no directory: %v", err)
	}
}

func TestFollowStream(t *testing.T) {
	p := sockPath(t)
	got := make(chan struct{})
	s := &Server{Path: p, Guard: guard{}, Handler: HandlerFunc(func(context.Context, Request) Response { return Response{OK: true} }),
		Follow: func(ctx context.Context, send func(Response) error) {
			for i := uint64(1); i <= 3; i++ {
				if err := send(Response{OK: true, Ask: &Ask{ID: i, State: AskPending}}); err != nil {
					return
				}
			}
			<-ctx.Done()
			close(got)
		}}
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	sctx, scancel := context.WithCancel(context.Background())
	go s.Serve(sctx)
	t.Cleanup(func() { scancel(); s.Close() })

	c := &Client{Path: p, Guard: guard{}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var ids []uint64
	stop := errors.New("stop")
	err := c.Follow(ctx, func(r Response) error {
		ids = append(ids, r.Ask.ID)
		if len(ids) == 3 {
			return stop
		}
		return nil
	})
	if err != stop || len(ids) != 3 || ids[2] != 3 {
		t.Fatalf("%v %v", ids, err)
	}
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not see the disconnect")
	}
}

func TestFollowRefusedWithoutHandler(t *testing.T) {
	p := sockPath(t)
	serve(t, p, guard{})
	c := &Client{Path: p, Guard: guard{}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Follow(ctx, func(Response) error { return nil }); err == nil {
		t.Fatal("follow without a handler was not refused")
	}
}
