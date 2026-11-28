package ipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPeerGuardDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	g := NewPeerGuard()
	// The user temp directory inherits the profile DACL.
	if err := g.CheckDir(dir); err != nil {
		t.Fatalf("own directory rejected: %v", err)
	}
	f := filepath.Join(dir, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.CheckDir(f); err == nil {
		t.Fatal("file accepted as a directory")
	}
}

// Server and client in one process: the peer is the same user.
func TestPeerGuardSameUser(t *testing.T) {
	dir := t.TempDir()
	srv := &Server{Path: filepath.Join(dir, "run", "watch.sock"), Guard: NewPeerGuard(),
		Handler: HandlerFunc(func(context.Context, Request) Response { return Response{OK: true} })}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)
	cl := &Client{Path: srv.Path, Guard: NewPeerGuard()}
	if _, err := cl.Call(ctx, Request{Op: OpPing}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckPeerNotUnix(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := NewPeerGuard().CheckPeer(a); err == nil {
		t.Fatal("non-unix socket accepted")
	}
}
