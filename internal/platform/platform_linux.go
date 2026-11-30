//go:build linux

package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/watch"
)

// SystemDirs are the directories searched for external programs. PATH is
// not used: a directory from the user PATH could substitute a program.
var SystemDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"}

// ErrToolUnsafe means the program was found but a non-root user could
// replace it.
var ErrToolUnsafe = errors.New("program is not owned by root or is writable by group or others")

// systemTool returns the absolute path of a program from SystemDirs. The
// real file (after resolving links) and its directory are owned by root and
// not writable by group or others.
func systemTool(name string) (string, error) {
	var last error = os.ErrNotExist
	for _, d := range SystemDirs {
		p := filepath.Join(d, name)
		r, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		fi, err := os.Stat(r)
		if err != nil {
			last = err
			continue
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			last = fmt.Errorf("%s is not an executable file", p)
			continue
		}
		if err := rootOwned(r, fi); err != nil {
			last = err
			continue
		}
		dfi, err := os.Stat(filepath.Dir(r))
		if err != nil {
			last = err
			continue
		}
		if err := rootOwned(filepath.Dir(r), dfi); err != nil {
			last = err
			continue
		}
		return p, nil
	}
	return "", fmt.Errorf("%s not found in %v: %w", name, SystemDirs, last)
}

func rootOwned(p string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: %w", p, ErrToolUnsafe)
	}
	return nil
}

// linuxPlatform is the set of Linux parts: gocryptfs, libfido2 tools, sysfs
// and netlink, /proc, loginctl, SO_PEERCRED, prctl and mlock.
type linuxPlatform struct{ Unimplemented }

// mlocker is one per process: page counters must not be lost on a repeated
// Current call.
var (
	mlockOnce sync.Once
	mlocker   *secret.Mlocker
)

func newPlatform() Platform {
	// Memory locking and process hardening are set up before the first
	// secret.
	mlockOnce.Do(func() {
		mlocker = secret.NewMlocker()
		secret.SetLocker(mlocker)
		secret.SetHardener(secret.LinuxHardener{})
	})
	return linuxPlatform{Unimplemented{Name: "linux"}}
}

func (linuxPlatform) Layout() (config.Layout, error) { return config.DefaultLayout() }

func (linuxPlatform) Authenticator(ids []config.USBID) (fido.Authenticator, error) {
	return fido.Default(systemTool, ids)
}

func (linuxPlatform) Backend() string { return vault.BackendGocryptfs }

// Vault returns gocryptfs. Without gocryptfs the vault is still created: the
// state is read from the mount table, and close needs only fusermount3.
func (linuxPlatform) Vault(spec vault.Spec) (vault.Vault, error) {
	var t vault.GocryptfsTools
	var errs []error
	gc, err := systemTool("gocryptfs")
	if err != nil {
		errs = append(errs, fmt.Errorf("%w (package gocryptfs)", err))
	}
	fm, err := systemTool("fusermount3")
	if err != nil {
		if fm2, err2 := systemTool("fusermount"); err2 == nil {
			fm = fm2
		} else {
			errs = append(errs, fmt.Errorf("%w (package fuse3)", err))
		}
	}
	t.Gocryptfs, t.Fusermount, t.LookupErr = gc, fm, errors.Join(errs...)
	return vault.NewGocryptfs(spec, t)
}

func (linuxPlatform) Presence() (watch.Presence, error) { return watch.Sysfs{}, nil }

func (linuxPlatform) Notifier() (watch.Notifier, error) { return watch.Uevent{}, nil }

func (linuxPlatform) Pinger() (watch.Pinger, error) {
	n, err := watch.SDNotifyFromEnv()
	if err != nil || n == nil {
		// Return an empty interface: a nil pointer inside an interface is
		// not nil.
		return nil, err
	}
	return n, nil
}

// Prompter runs notify-send when installed (package libnotify-bin);
// without it there is no notification, the key LED blinks.
func (linuxPlatform) Prompter() (Prompter, error) {
	ns, err := systemTool("notify-send")
	if err != nil {
		return nil, nil
	}
	return CommandPrompter{Args: NotifySendArgs(ns)}, nil
}

// Idle asks GNOME Mutter over the session bus through gdbus; other
// desktops answer with an error and idle_close is off.
func (linuxPlatform) Idle() (watch.IdleSource, error) {
	g, err := systemTool("gdbus")
	if err != nil {
		return nil, err
	}
	return watch.MutterIdle{Path: g}, nil
}

func (linuxPlatform) Procs() (closer.Procs, error) { return closer.NewProcFS(), nil }

func (linuxPlatform) Locker() (closer.Locker, error) {
	lc, err := systemTool("loginctl")
	if err != nil {
		return nil, err
	}
	ds, _ := systemTool("dbus-send")
	return closer.NewSessionLocker(lc, ds)
}

func (linuxPlatform) Runner() closer.Runner { return closer.ExecRunner{} }

func (linuxPlatform) Tools() closer.Tools {
	var t closer.Tools
	t.SSH, _ = systemTool("ssh")
	t.SSHAdd, _ = systemTool("ssh-add")
	t.GPG, _ = systemTool("gpg")
	t.GPGConf, _ = systemTool("gpgconf")
	return t
}

func (linuxPlatform) IPC() (ipc.Guard, error) { return ipc.NewPeerGuard(), nil }

// Harden sets prctl(PR_SET_DUMPABLE, 0) and RLIMIT_CORE=0, then checks that
// mlock locks secret.MaxLocked bytes. Without locking, secrets could reach
// swap: any failure means refusing to handle secrets, as on macOS and
// Windows. After the check locking is mandatory: a buffer that still fails
// to lock yields an error instead of running unprotected.
func (linuxPlatform) Harden() error {
	if err := secret.Harden(); err != nil {
		return err
	}
	if err := secret.ProbeLock(secret.MaxLocked); err != nil {
		return fmt.Errorf("%w; RLIMIT_MEMLOCK: %s", err, MemlockLimit())
	}
	secret.RequireLock(true)
	return nil
}

// MemlockLimit returns the process RLIMIT_MEMLOCK as text.
func MemlockLimit() string {
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &r); err != nil {
		return "unknown: " + err.Error()
	}
	if r.Cur == unix.RLIM_INFINITY {
		return "unlimited"
	}
	return fmt.Sprintf("%d KiB", r.Cur>>10)
}
