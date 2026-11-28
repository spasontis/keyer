//go:build linux

package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spasontis/keyer/internal/vault"
)

// Linux parts are built without touching the key, the session or vaults:
// the test only checks that none is left as a stub.
func TestLinuxPlatformParts(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_DATA_HOME", filepath.Join(d, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(d, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(d, "config"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(d, "run"))
	t.Setenv("NOTIFY_SOCKET", "")

	p := Current()
	if p.OS() != "linux" || p.Backend() != vault.BackendGocryptfs {
		t.Fatalf("%s %s", p.OS(), p.Backend())
	}
	l, err := p.Layout()
	if err != nil {
		t.Fatal(err)
	}
	if l.Data != filepath.Join(d, "data", "keyer") || l.Run != filepath.Join(d, "run", "keyer") {
		t.Fatalf("%+v", l)
	}
	if _, err := p.Presence(); err != nil {
		t.Fatal(err)
	}
	if n, err := p.Notifier(); err != nil || n == nil {
		t.Fatalf("events: %v %v", n, err)
	}
	if pg, err := p.Pinger(); err != nil || pg != nil {
		t.Fatalf("no heartbeats without NOTIFY_SOCKET: %v %v", pg, err)
	}
	if _, err := p.Procs(); err != nil {
		t.Fatal(err)
	}
	if g, err := p.IPC(); err != nil || g == nil {
		t.Fatalf("socket check: %v", err)
	}
	if _, err := p.Locker(); err != nil && errors.Is(err, ErrNotImplemented) {
		t.Fatal(err)
	}
	if _, err := p.Authenticator(nil); err != nil && errors.Is(err, ErrNotImplemented) {
		t.Fatal(err)
	}
	tools := p.Tools()
	for _, s := range []string{tools.SSH, tools.SSHAdd} {
		if s != "" && !filepath.IsAbs(s) {
			t.Fatalf("path %q", s)
		}
	}

	root := filepath.Join(l.Data, "place")
	v, err := p.Vault(vault.Spec{Place: "place", Root: root, Backend: vault.BackendGocryptfs})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := v.State(context.Background()); err != nil || st != vault.StateClosed {
		t.Fatalf("vault in a temp directory: %v %v", st, err)
	}
	if _, err := p.Vault(vault.Spec{Place: "place", Root: root, Backend: "sparsebundle"}); err == nil {
		t.Fatal("macOS backend accepted on Linux")
	}
}

func TestSystemTool(t *testing.T) {
	p, err := systemTool("sh")
	if err != nil {
		t.Skip("sh not found in system directories:", err)
	}
	if !filepath.IsAbs(p) {
		t.Fatalf("path %q", p)
	}
	if _, err := systemTool("keyer-no-such-program"); err == nil {
		t.Fatal("nonexistent program found")
	}
	old := SystemDirs
	defer func() { SystemDirs = old }()
	// A user directory is not owned by root: a program from it is not used.
	d := t.TempDir()
	SystemDirs = []string{d}
	if err := os.WriteFile(filepath.Join(d, "sh"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := systemTool("sh"); !errors.Is(err, ErrToolUnsafe) {
		t.Fatalf("user program accepted: %v", err)
	}
}
