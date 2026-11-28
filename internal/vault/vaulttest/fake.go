// Package vaulttest provides a fake vault for tests. The content of a closed
// vault moves from the mount point to a hidden directory, so the closed mount
// point is empty, as with a real backend.
package vaulttest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/spasontis/keyer/internal/vault"
)

// Fake is a vault in the test directory.
type Fake struct {
	mu      sync.Mutex
	spec    vault.Spec
	state   vault.State
	created bool
	sum     [32]byte
	calls   []string

	// Errors returned by the calls.
	CreateErr, OpenErr, CloseErr, ForceErr, StateErr error
	// Stuck makes Close return success while the vault stays open.
	Stuck bool
	// OnClose is called at the start of Close (records ordering in tests).
	OnClose func(force bool)
}

// ErrOutsideTemp means the fake object path is outside the temp directory.
var ErrOutsideTemp = errors.New("fake vault outside the temp directory")

// InTemp checks that the path is inside the OS temp directory.
func InTemp(p string) error {
	tmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return err
	}
	if r, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		abs = filepath.Join(r, filepath.Base(abs))
	}
	if !strings.HasPrefix(abs, tmp+string(filepath.Separator)) {
		return fmt.Errorf("%w: %s", ErrOutsideTemp, p)
	}
	return nil
}

// New creates a fake vault. Spec.Root outside the temp directory fails the test.
func New(t testing.TB, spec vault.Spec) *Fake {
	t.Helper()
	if err := InTemp(spec.Root); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(spec.MountPoint(), 0o700); err != nil {
		t.Fatal(err)
	}
	return &Fake{spec: spec}
}

func (f *Fake) store() string { return filepath.Join(f.spec.Root, ".fake-store") }

func (f *Fake) record(c string) { f.calls = append(f.calls, c) }

// Calls is the call log: create, open, close, close-force, state.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// SetStuck sets Stuck under the lock: the watcher reads it from another
// goroutine.
func (f *Fake) SetStuck(v bool) {
	f.mu.Lock()
	f.Stuck = v
	f.mu.Unlock()
}

// SetState sets the state without calling the backend.
func (f *Fake) SetState(s vault.State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = s
}

func (f *Fake) Name() string       { return f.spec.Place }
func (f *Fake) MountPoint() string { return f.spec.MountPoint() }

// State and Close with an expired ctx fail, as real backends do:
// gocryptfs returns StateFail, os/exec does not start the program.
func (f *Fake) State(ctx context.Context) (vault.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("state")
	if err := ctx.Err(); err != nil {
		return vault.StateFail, err
	}
	if f.StateErr != nil {
		return vault.StateFail, f.StateErr
	}
	return f.state, nil
}

func (f *Fake) Create(_ context.Context, pw []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("create")
	if f.CreateErr != nil {
		return f.CreateErr
	}
	if f.created {
		return errors.New("container already exists")
	}
	if err := os.MkdirAll(f.store(), 0o700); err != nil {
		return err
	}
	f.created, f.sum = true, sha256.Sum256(pw)
	return nil
}

func (f *Fake) Open(_ context.Context, pw []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("open")
	if f.OpenErr != nil {
		return f.OpenErr
	}
	if !f.created {
		return errors.New("no container")
	}
	if f.state == vault.StateOpen {
		return errors.New("already open")
	}
	if sha256.Sum256(pw) != f.sum {
		return errors.New("wrong password")
	}
	mnt := f.spec.MountPoint()
	if err := os.Remove(mnt); err != nil {
		return fmt.Errorf("mount point not empty: %w", err)
	}
	if err := os.Rename(f.store(), mnt); err != nil {
		return err
	}
	f.state = vault.StateOpen
	return nil
}

func (f *Fake) Close(ctx context.Context, force bool) error {
	f.mu.Lock()
	cb := f.OnClose
	f.mu.Unlock()
	if cb != nil {
		cb(force)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if force {
		f.record("close-force")
		if f.ForceErr != nil {
			return f.ForceErr
		}
	} else {
		f.record("close")
		if f.CloseErr != nil {
			return f.CloseErr
		}
	}
	if f.Stuck || f.state != vault.StateOpen {
		if f.state == vault.StateFail && !f.Stuck {
			f.state = vault.StateClosed
		}
		return nil
	}
	mnt := f.spec.MountPoint()
	if err := os.Rename(mnt, f.store()); err != nil {
		return err
	}
	if err := os.Mkdir(mnt, 0o700); err != nil {
		return err
	}
	f.state = vault.StateClosed
	return nil
}

// Factory returns the same Fake for the same Root.
type Factory struct {
	T     testing.TB
	mu    sync.Mutex
	fakes map[string]*Fake
	// Hook configures a new Fake.
	Hook func(*Fake)
}

// Vault is the fake vault of a place.
func (fa *Factory) Vault(spec vault.Spec) (vault.Vault, error) {
	return fa.Get(spec), nil
}

// Get returns the Fake of a place; it is created on first access.
func (fa *Factory) Get(spec vault.Spec) *Fake {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	if fa.fakes == nil {
		fa.fakes = map[string]*Fake{}
	}
	if f, ok := fa.fakes[spec.Root]; ok {
		return f
	}
	f := New(fa.T, spec)
	if fa.Hook != nil {
		fa.Hook(f)
	}
	fa.fakes[spec.Root] = f
	return f
}
