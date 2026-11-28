//go:build linux && integration

package vault

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Real gocryptfs and FUSE without root: go test -tags integration ./internal/vault
// Skipped if gocryptfs, fusermount3 or /dev/fuse is missing. The vault is created
// only in the temp directory.
func TestGocryptfsIntegration(t *testing.T) {
	gc, err := exec.LookPath("gocryptfs")
	if err != nil {
		t.Skip("no gocryptfs")
	}
	fm, err := exec.LookPath("fusermount3")
	if err != nil {
		t.Skip("no fusermount3")
	}
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("no /dev/fuse")
	}
	d := t.TempDir()
	if !strings.HasPrefix(d, os.TempDir()+"/") {
		t.Fatalf("outside the temp directory: %s", d)
	}
	root := filepath.Join(d, "place")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	g, err := NewGocryptfs(Spec{Place: "place", Root: root, Backend: BackendGocryptfs}, GocryptfsTools{Gocryptfs: gc, Fusermount: fm})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	defer g.Close(context.Background(), true)

	if err := g.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	pw := []byte("integration-test-password-0123456789abcdef")
	if err := g.Create(ctx, pw); err != nil {
		t.Fatal(err)
	}
	if err := g.Open(ctx, pw); err != nil {
		t.Fatal(err)
	}
	if st, err := g.State(ctx); err != nil || st != StateOpen {
		t.Fatalf("after Open: %v %v", st, err)
	}
	id := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	if err := WriteID(g.MountPoint(), id); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(ctx, false); err != nil {
		t.Fatal(err)
	}
	if st, err := g.State(ctx); err != nil || st != StateClosed {
		t.Fatalf("after Close: %v %v", st, err)
	}
	if fi, _ := os.Lstat(g.MountPoint()); fi.Mode().Perm() != 0o500 {
		t.Fatalf("closed mount point mode %o", fi.Mode().Perm())
	}
	if err := CheckID(g.MountPoint(), id); err == nil {
		t.Fatal("label visible in the closed mount point")
	}
	if err := g.Open(ctx, []byte("wrong-password-0123456789abcdef0123456789a")); err == nil {
		t.Fatal("wrong password opened the vault")
	}
	if err := g.Open(ctx, pw); err != nil {
		t.Fatal(err)
	}
	if err := CheckID(g.MountPoint(), id); err != nil {
		t.Fatal(err)
	}
	// Holder: working directory inside the mount point; graceful close fails,
	// forced close detaches the mount point.
	sl := exec.Command("sleep", "30")
	sl.Dir = g.MountPoint()
	if err := sl.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sl.Process.Kill(); _ = sl.Wait() }()
	if err := g.Close(ctx, false); err == nil {
		t.Log("graceful close succeeded with a holder")
	}
	if err := g.Close(ctx, true); err != nil {
		t.Fatal(err)
	}
	if st, err := g.State(ctx); err != nil || st != StateClosed {
		t.Fatalf("after -uz: %v %v", st, err)
	}
}
