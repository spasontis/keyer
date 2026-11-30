// Package vault provides session vaults: an encrypted container with a mount
// point. Backends are gocryptfs (Linux), hdiutil sparsebundle (macOS) and
// cppcryptfs (Windows); the core only knows the Vault interface.
package vault

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// State is the vault state. StateFail counts as LOCKED for starting clients:
// keyer run refuses, close is retried.
type State int

const (
	StateClosed State = iota
	StateOpen
	StateFail
)

func (s State) String() string {
	switch s {
	case StateClosed:
		return "LOCKED"
	case StateOpen:
		return "OPEN"
	default:
		return "FAILED"
	}
}

// Vault is one vault. The password arrives as []byte; the backend passes it to
// the child process over a pipe and keeps no copies; the caller zeroes it.
type Vault interface {
	Name() string
	MountPoint() string
	// State is Closed, Open or Fail; a poll error yields StateFail.
	State(ctx context.Context) (State, error)
	// Create creates an empty container. The mount point stays closed.
	Create(ctx context.Context, password []byte) error
	// Open mounts the container at MountPoint.
	Open(ctx context.Context, password []byte) error
	// Close unmounts; force means forced unmount (fusermount3 -uz,
	// hdiutil detach -force, cppcryptfsctl -f).
	Close(ctx context.Context, force bool) error
}

// PointChecker checks the closed mount point for keyer status and keyer check:
// an unused mount point has mode 0500 and is not writable. Mode 0700 on an
// empty mount point remains if opening was interrupted between chmod and
// mount; an autostarted client then writes its profile to disk unencrypted.
type PointChecker interface {
	CheckClosedPoint() error
}

// ErrPointMode means the closed mount point mode is not 0500.
var ErrPointMode = errors.New("closed mount point is writable: mode is not 0500")

// Prober checks that the backend is installed and available, for keyer check.
type Prober interface {
	Probe(ctx context.Context) error
}

// Spec is a place on disk. The layout inside Root is up to the backend, except
// for the header and the mount point.
type Spec struct {
	Place   string
	Root    string
	Backend string
}

// Names in the place directory and inside the vault.
const (
	HeaderFile   = "keyer.json"
	MountDir     = "mnt"
	IDFile       = ".keyer-id"
	SettingsDir  = ".keyer"
	SettingsFile = "settings.json"
	// GPGDir is the GnuPG home of the derived OpenPGP key inside the vault:
	// the secret key gpg-agent stores there is encrypted at rest with the
	// vault, and a short name keeps the agent socket path within sun_path.
	GPGDir = "gpg"
	// GPGRecipientsFile holds the armored public keys gpg open imports:
	// the recipients of the encrypted repositories.
	GPGRecipientsFile = "gpg-recipients.asc"
)

// HeaderPath is the keyer.json path.
func (s Spec) HeaderPath() string { return filepath.Join(s.Root, HeaderFile) }

// MountPoint is the mount point.
func (s Spec) MountPoint() string { return filepath.Join(s.Root, MountDir) }

// SettingsPath is the settings file inside an open vault.
func SettingsPath(mount string) string {
	return filepath.Join(mount, SettingsDir, SettingsFile)
}

// GPGHome is the GnuPG home inside an open vault.
func GPGHome(mount string) string { return filepath.Join(mount, SettingsDir, GPGDir) }

// GPGRecipientsPath is the recipients file inside an open vault.
func GPGRecipientsPath(mount string) string {
	return filepath.Join(mount, SettingsDir, GPGRecipientsFile)
}

// ErrNotImplemented means no backend is available for this OS.
var ErrNotImplemented = errors.New("not implemented on this OS")

// ErrIDMismatch means another vault is at the mount point or it is not mounted.
var ErrIDMismatch = errors.New("vault label .keyer-id mismatch: another vault at the mount point")

func idContent(vaultID []byte) []byte {
	return []byte(hex.EncodeToString(vaultID) + "\n")
}

// WriteID writes the vault label to the root of the open mount point.
func WriteID(mount string, vaultID []byte) error {
	return os.WriteFile(filepath.Join(mount, IDFile), idContent(vaultID), 0o600)
}

// CheckID checks the label: a regular file, not a link, content equal to
// the header vault_id.
func CheckID(mount string, vaultID []byte) error {
	p := filepath.Join(mount, IDFile)
	fi, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIDMismatch, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file", ErrIDMismatch)
	}
	f, err := os.Open(p)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIDMismatch, err)
	}
	defer f.Close()
	got, err := io.ReadAll(io.LimitReader(f, 128))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIDMismatch, err)
	}
	if !bytes.Equal(got, idContent(vaultID)) {
		return ErrIDMismatch
	}
	return nil
}

// Unimplemented is a vault stub for an OS without a backend. State returns
// StateFail: the state is unknown, the vault counts as locked but not closed.
type Unimplemented struct{ Spec Spec }

func (u Unimplemented) Name() string       { return u.Spec.Place }
func (u Unimplemented) MountPoint() string { return u.Spec.MountPoint() }
func (u Unimplemented) State(context.Context) (State, error) {
	return StateFail, ErrNotImplemented
}
func (Unimplemented) Create(context.Context, []byte) error { return ErrNotImplemented }
func (Unimplemented) Open(context.Context, []byte) error   { return ErrNotImplemented }
func (Unimplemented) Close(context.Context, bool) error    { return ErrNotImplemented }
