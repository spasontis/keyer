//go:build darwin

package ipc

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPeerGuardDir(t *testing.T) {
	g := PeerGuard{}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := g.CheckDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if g.CheckDir(dir) == nil {
		t.Fatal("directory 0750 accepted")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if g.CheckDir(link) == nil {
		t.Fatal("link accepted")
	}
	if g.CheckDir(filepath.Join(dir, "missing")) == nil {
		t.Fatal("nonexistent directory accepted")
	}
}

func TestPeerGuardConn(t *testing.T) {
	dir, err := os.MkdirTemp("", "kp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		done <- PeerGuard{}.CheckPeer(c)
	}()
	c, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := (PeerGuard{}).CheckPeer(&net.TCPConn{}); err == nil {
		t.Fatal("non-local socket accepted")
	}
}

func TestCheckXucred(t *testing.T) {
	if checkXucred(&unix.Xucred{Uid: 501}, 501) != nil {
		t.Fatal("own uid rejected")
	}
	if checkXucred(&unix.Xucred{Uid: 0}, 501) == nil {
		t.Fatal("foreign uid accepted")
	}
	if checkXucred(&unix.Xucred{Version: 7, Uid: 501}, 501) == nil {
		t.Fatal("foreign version accepted")
	}
	if checkXucred(nil, 501) == nil {
		t.Fatal("empty response accepted")
	}
}
