// Package platform is the set of platform parts that implement the core
// interfaces. The core compiles on all OSes without build tags;
// platform_<os>.go selects implementations by file name suffix.
package platform

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/watch"
)

// ErrNotImplemented means the part for this OS is not registered. Everything
// that depends on it refuses: FAILED counts as LOCKED.
var ErrNotImplemented = errors.New("not implemented on this OS")

// Platform is the set of platform parts of one OS.
type Platform interface {
	// OS returns linux, darwin or windows.
	OS() string
	// Layout returns the Keyer directories.
	Layout() (config.Layout, error)
	// Authenticator returns the connection to the key, limited to the
	// device list ids; empty ids means config.DefaultUSBIDs.
	Authenticator(ids []config.USBID) (fido.Authenticator, error)
	// Backend returns the default vault backend name for keyer init.
	Backend() string
	// Vault returns the vault of a place; Spec.Backend selects the backend.
	Vault(spec vault.Spec) (vault.Vault, error)
	// Presence returns the inserted key poll.
	Presence() (watch.Presence, error)
	// Notifier returns device events; nil without error means no events
	// (macOS v0).
	Notifier() (watch.Notifier, error)
	// Pinger returns OS service heartbeats; nil without error means no
	// service.
	Pinger() (watch.Pinger, error)
	// Idle returns the user input idle time source for idle_close; an
	// error means idle_close is off.
	Idle() (watch.IdleSource, error)
	// Procs returns the processes of the current user.
	Procs() (closer.Procs, error)
	// Locker returns the screen lock.
	Locker() (closer.Locker, error)
	// Runner starts programs without a shell.
	Runner() closer.Runner
	// Tools returns the absolute paths of ssh and ssh-add.
	Tools() closer.Tools
	// IPC returns the watcher socket checks.
	IPC() (ipc.Guard, error)
	// Harden disables core dumps and debugging and locks secret memory.
	Harden() error
}

// Current returns the platform of this OS.
func Current() Platform { return newPlatform() }

func notImpl(osName, part string) error {
	return fmt.Errorf("%s, %s: %w", osName, part, ErrNotImplemented)
}

// Unimplemented is a stub where every part returns "not implemented".
// Platform files embed it and replace parts as they become available.
type Unimplemented struct{ Name string }

func (u Unimplemented) OS() string { return u.Name }
func (u Unimplemented) Layout() (config.Layout, error) {
	return config.Layout{}, notImpl(u.Name, "directories")
}
func (u Unimplemented) Authenticator([]config.USBID) (fido.Authenticator, error) {
	return nil, notImpl(u.Name, "FIDO2 key")
}
func (u Unimplemented) Backend() string { return "none" }
func (u Unimplemented) Vault(vault.Spec) (vault.Vault, error) {
	return nil, notImpl(u.Name, "vault")
}
func (u Unimplemented) Presence() (watch.Presence, error) {
	return nil, notImpl(u.Name, "key poll")
}
func (u Unimplemented) Notifier() (watch.Notifier, error) {
	return nil, notImpl(u.Name, "device events")
}
func (u Unimplemented) Pinger() (watch.Pinger, error) { return nil, nil }
func (u Unimplemented) Idle() (watch.IdleSource, error) {
	return nil, notImpl(u.Name, "user idle time")
}
func (u Unimplemented) Procs() (closer.Procs, error) {
	return nil, notImpl(u.Name, "processes")
}
func (u Unimplemented) Locker() (closer.Locker, error) {
	return nil, notImpl(u.Name, "screen lock")
}
func (u Unimplemented) Runner() closer.Runner { return closer.ExecRunner{} }
func (u Unimplemented) Tools() closer.Tools   { return closer.Tools{} }
func (u Unimplemented) IPC() (ipc.Guard, error) {
	return nil, notImpl(u.Name, "socket check")
}
func (u Unimplemented) Harden() error { return notImpl(u.Name, "process hardening") }

// Compile-time check: the stub covers the whole interface.
var _ Platform = Unimplemented{}

// GuardFuncs is a Guard built from two functions.
type GuardFuncs struct {
	Dir  func(dir string) error
	Peer func(c net.Conn) error
}

func (g GuardFuncs) CheckDir(dir string) error  { return g.Dir(dir) }
func (g GuardFuncs) CheckPeer(c net.Conn) error { return g.Peer(c) }

// LockerFunc is a Locker built from a function.
type LockerFunc func(ctx context.Context) error

func (f LockerFunc) Lock(ctx context.Context) error { return f(ctx) }

// Finding is the result of one environment check for keyer check.
type Finding struct {
	What string
	OK   string // text on success
	Err  error  // error: a threat model protection does not hold
	Warn string // WARNING: not an error, but a protection limitation
}

// Auditor runs environment checks that do not touch secrets themselves:
// memory locking, swap, hibernation, screen lock.
// Optional platform part.
type Auditor interface {
	Audit(ctx context.Context) []Finding
}
