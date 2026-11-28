package ipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPeerGuardDir(t *testing.T) {
	g := NewPeerGuard()
	d := t.TempDir()
	ok := filepath.Join(d, "ok")
	open := filepath.Join(d, "open")
	file := filepath.Join(d, "file")
	link := filepath.Join(d, "link")
	if err := os.Mkdir(ok, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(open, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ok, link); err != nil {
		t.Fatal(err)
	}
	if err := g.CheckDir(ok); err != nil {
		t.Fatalf("directory 0700 rejected: %v", err)
	}
	for _, p := range []string{open, file, link, filepath.Join(d, "missing")} {
		if err := g.CheckDir(p); err == nil {
			t.Fatalf("%s accepted", p)
		}
	}
	other := PeerGuard{UID: os.Getuid() + 1}
	if err := other.CheckDir(ok); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Fatalf("foreign owner: %v", err)
	}
}

func TestPeerGuardPeer(t *testing.T) {
	d := t.TempDir()
	sock := filepath.Join(d, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acc := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			acc <- c
		}
	}()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := <-acc
	defer s.Close()
	if err := NewPeerGuard().CheckPeer(s); err != nil {
		t.Fatalf("own peer rejected: %v", err)
	}
	if err := NewPeerGuard().CheckPeer(c); err != nil {
		t.Fatalf("own server rejected: %v", err)
	}
	if err := (PeerGuard{UID: os.Getuid() + 1}).CheckPeer(s); err == nil {
		t.Fatal("peer with another uid accepted")
	}
	tc, ts := net.Pipe()
	defer tc.Close()
	defer ts.Close()
	if err := NewPeerGuard().CheckPeer(tc); err == nil {
		t.Fatal("non-unix connection accepted")
	}
}

// Server and client with Linux checks: the request goes through.
func TestPeerGuardServer(t *testing.T) {
	d := t.TempDir()
	run := filepath.Join(d, "run")
	srv := &Server{Path: filepath.Join(run, "watch.sock"), Guard: NewPeerGuard(), Handler: HandlerFunc(func(context.Context, Request) Response {
		return Response{OK: true, Healthy: true, KeyPresent: true}
	})}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	cl := &Client{Path: srv.Path, Guard: NewPeerGuard()}
	resp, err := cl.Call(ctx, Request{Op: OpPing})
	if err != nil || !resp.Healthy {
		t.Fatalf("%+v %v", resp, err)
	}
	if err := os.Chmod(run, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Call(ctx, Request{Op: OpPing}); err == nil {
		t.Fatal("directory 0755 accepted by the client")
	}
}
