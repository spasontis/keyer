//go:build darwin

package platform

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/toolcheck"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/watch"
)

// Darwin is the set of macOS platform parts:
//
//	directories ~/Library/Application Support/keyer, ~/Library/Logs/keyer
//	key         libfido2 tools from Homebrew or MacPorts
//	vault       encrypted hdiutil sparsebundle
//	watcher     ioreg poll; no IOKit events and no service heartbeats
//	close       sysctl and lsof, pmset displaysleepnow
//	socket      directory 0700, LOCAL_PEERCRED
//	hardening   mlock, RLIMIT_CORE=0, PT_DENY_ATTACH
type Darwin struct{ Unimplemented }

var _ Platform = Darwin{}

func newPlatform() Platform {
	secret.SetLocker(secret.NewMemLocker())
	secret.SetHardener(secret.ProcessHardener{})
	return Darwin{Unimplemented{Name: "darwin"}}
}

// Layout returns directories under $HOME.
func (Darwin) Layout() (config.Layout, error) { return config.DefaultLayout() }

// Authenticator uses fido2-assert, fido2-cred and fido2-token from one
// directory.
func (Darwin) Authenticator(ids []config.USBID) (fido.Authenticator, error) {
	return fido.Default(ids)
}

// Backend returns sparsebundle.
func (Darwin) Backend() string { return vault.BackendSparsebundle }

// Vault returns the vault of a place; any other backend in the header is
// refused.
func (Darwin) Vault(spec vault.Spec) (vault.Vault, error) {
	if spec.Backend != vault.BackendSparsebundle {
		return nil, fmt.Errorf("darwin: vault backend %q not supported, available %q", spec.Backend, vault.BackendSparsebundle)
	}
	return vault.NewSparsebundle(spec)
}

// Presence polls ioreg.
func (Darwin) Presence() (watch.Presence, error) { return watch.IORegPresence{}, nil }

// Notifier: IOKit notifications require cgo; v0 has no events, only the
// poll.
func (Darwin) Notifier() (watch.Notifier, error) { return nil, nil }

// Pinger: launchd accepts no heartbeats; KeepAlive provides restarts.
func (Darwin) Pinger() (watch.Pinger, error) { return nil, nil }

// Prompter shows a notification through osascript.
func (Darwin) Prompter() (Prompter, error) {
	return CommandPrompter{Args: OsascriptArgs("/usr/bin/osascript")}, nil
}

// Idle reads HIDIdleTime of IOHIDSystem through ioreg.
func (Darwin) Idle() (watch.IdleSource, error) { return watch.IORegIdle{Path: watch.IORegPath}, nil }

// Procs uses sysctl kern.proc.uid and lsof.
func (Darwin) Procs() (closer.Procs, error) { return closer.DarwinProcs{}, nil }

// Locker runs pmset displaysleepnow and checks the password delay.
func (Darwin) Locker() (closer.Locker, error) { return closer.PMSetLocker{}, nil }

// Runner starts programs without a shell.
func (Darwin) Runner() closer.Runner { return closer.ExecRunner{} }

// DarwinGPGDirs lists the GnuPG directories on macOS in search order:
// MacPorts, GPG Suite; both install as root. Homebrew installs into a
// prefix the user owns and is not searched.
var DarwinGPGDirs = []string{"/opt/local/bin", "/usr/local/MacGPG2/bin"}

// gpgNames are the GnuPG programs that must be owned by root: gpg reads the
// derived secret key from stdin, gpg-agent (started by gpg from its own
// prefix) holds it, gpgconf stops the agent.
var gpgNames = []string{"gpg", "gpgconf", "gpg-agent"}

// ToolDir returns the first of dirs that holds all the named programs, each
// passing toolcheck.Trusted (owned by root with its libraries and the
// directories above them).
func ToolDir(dirs []string, names ...string) (string, error) {
	return toolDir(dirs, names, toolcheck.Trusted)
}

func toolDir(dirs, names []string, trusted func(string) error) (string, error) {
	var errs []error
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			errs = append(errs, fmt.Errorf("%s: path is not absolute", dir))
			continue
		}
		var err error
		for _, n := range names {
			if err = trusted(filepath.Join(dir, n)); err != nil {
				break
			}
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		return dir, nil
	}
	return "", fmt.Errorf("%s owned by root not found (MacPorts: sudo port install gnupg2; Homebrew is owned by the user and not used): %w", strings.Join(names, ", "), errors.Join(errs...))
}

// Tools returns the system ssh and ssh-add, and gpg and gpgconf from the
// first directory where gpg, gpgconf and gpg-agent pass ToolDir: macOS ships
// no GnuPG. Without one the GnuPG paths stay empty and keyer gpg open
// refuses.
func (Darwin) Tools() closer.Tools {
	t := closer.Tools{SSH: "/usr/bin/ssh", SSHAdd: "/usr/bin/ssh-add"}
	if dir, err := ToolDir(DarwinGPGDirs, gpgNames...); err == nil {
		t.GPG, t.GPGConf = filepath.Join(dir, "gpg"), filepath.Join(dir, "gpgconf")
	}
	return t
}

// IPC checks the directory and LOCAL_PEERCRED.
func (Darwin) IPC() (ipc.Guard, error) { return ipc.PeerGuard{}, nil }

// Harden sets RLIMIT_CORE=0 and PT_DENY_ATTACH, then checks that mlock
// locks a buffer. Any failure means refusing to handle secrets.
func (Darwin) Harden() error {
	if err := secret.Harden(); err != nil {
		return err
	}
	if err := secret.ProbeLock(secret.MaxLocked); err != nil {
		return fmt.Errorf("darwin: %w", err)
	}
	secret.RequireLock(true)
	return nil
}
