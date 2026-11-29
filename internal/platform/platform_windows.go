//go:build windows

package platform

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"

	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/watch"
)

// Windows parts:
//
//	directories   %LOCALAPPDATA%\keyer (SHGetKnownFolderPath)
//	key           webauthn.dll, hmac-secret; credential creation on Linux or macOS
//	vault         cppcryptfs (gocryptfs format) on Dokany, under the watcher
//	              job object
//	poll, events  cfgmgr32: CM_Get_Device_Interface_List, CM_Register_Notification
//	processes     Toolhelp32, WM_CLOSE, TerminateProcess, Restart Manager
//	screen        LockWorkStation
//	socket        AF_UNIX, directory DACL, SIO_AF_UNIX_GETPEERPID
//	hardening     process DACL, WER without dumps, VirtualLock
//
// There is no OS service with heartbeats: a scheduled task restarts the
// watcher after a failure (contrib/windows/keyer-watch.xml).
type windowsPlatform struct {
	Unimplemented
}

func newPlatform() Platform {
	secret.SetLocker(secret.NewVirtualLocker())
	secret.SetHardener(secret.WindowsHardener{})
	return windowsPlatform{Unimplemented{Name: "windows"}}
}

// BackendCppcryptfs is the vault backend name in keyer.json.
const BackendCppcryptfs = "cppcryptfs"

func (windowsPlatform) Layout() (config.Layout, error) { return config.DefaultLayout() }

func (windowsPlatform) Authenticator(ids []config.USBID) (fido.Authenticator, error) {
	return fido.Default(ids)
}

func (windowsPlatform) Backend() string { return BackendCppcryptfs }

var (
	toolsOnce sync.Once
	tools     vault.CppcryptfsTools
	toolsErr  error
)

// cppTools returns the cppcryptfs paths and the watcher pid file in the
// socket directory.
func cppTools() (vault.CppcryptfsTools, error) {
	toolsOnce.Do(func() {
		l, err := config.DefaultLayout()
		if err != nil {
			toolsErr = err
			return
		}
		tools, toolsErr = vault.FindCppcryptfs(vault.CppcryptfsDirs(), filepath.Join(l.Run, "cppcryptfs.pid"))
	})
	return tools, toolsErr
}

// Vault returns cppcryptfs. Without the programs the vault is still created:
// State works from the mount point, open and close fail with an error, and
// Probe names the cause.
func (windowsPlatform) Vault(spec vault.Spec) (vault.Vault, error) {
	switch spec.Backend {
	case BackendCppcryptfs, "gocryptfs":
		t, _ := cppTools()
		return vault.NewCppcryptfs(spec, t)
	case "veracrypt":
		return nil, fmt.Errorf("backend veracrypt (fallback, keyfile from a named pipe): %w", ErrNotImplemented)
	default:
		return nil, fmt.Errorf("backend %q is not supported on Windows", spec.Backend)
	}
}

func (windowsPlatform) Presence() (watch.Presence, error) { return watch.DevicePresence{}, nil }

// Notifier returns device events and starts cppcryptfs under the watcher
// job object: Notifier.Run lives as long as the watcher.
func (windowsPlatform) Notifier() (watch.Notifier, error) {
	t, err := cppTools()
	if err != nil {
		return nil, fmt.Errorf("cppcryptfs: %w", err)
	}
	return &supervisedNotifier{inner: watch.DeviceNotifier{}, sup: &vault.Supervisor{Tools: t}}, nil
}

// supervisedNotifier starts cppcryptfs before receiving events. A start
// failure is an events error: the watcher closes everything and exits.
type supervisedNotifier struct {
	inner watch.Notifier
	sup   *vault.Supervisor
}

func (n *supervisedNotifier) Run(ctx context.Context, ids []config.USBID, out chan<- watch.Event) error {
	if err := n.sup.Start(); err != nil {
		return fmt.Errorf("cppcryptfs under the watcher: %w", err)
	}
	return n.inner.Run(ctx, ids, out)
}

// Prompter: none, webauthn.dll shows its own system dialog for the touch.
func (windowsPlatform) Prompter() (Prompter, error) { return nil, nil }

// Idle calls GetLastInputInfo in the user session of the watcher task.
func (windowsPlatform) Idle() (watch.IdleSource, error) { return watch.LastInputIdle{}, nil }

func (windowsPlatform) Procs() (closer.Procs, error) { return closer.NewWindowsProcs() }

func (windowsPlatform) Locker() (closer.Locker, error) { return closer.WorkstationLocker{}, nil }

func (windowsPlatform) Runner() closer.Runner { return closer.HiddenRunner{} }

// Tools returns the OpenSSH bundled with Windows. It has no ControlMaster:
// Windows settings must not contain ControlPath directories, only ssh-add -D
// remains.
func (windowsPlatform) Tools() closer.Tools {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return closer.Tools{}
	}
	dir := filepath.Join(sys, "OpenSSH")
	return closer.Tools{SSH: filepath.Join(dir, "ssh.exe"), SSHAdd: filepath.Join(dir, "ssh-add.exe")}
}

func (windowsPlatform) IPC() (ipc.Guard, error) { return ipc.NewPeerGuard(), nil }

// Harden applies process hardening and checks memory locking: without
// VirtualLock secrets could reach the swap file.
func (windowsPlatform) Harden() error {
	if err := secret.Harden(); err != nil {
		return err
	}
	b := secret.New(32)
	defer b.Destroy()
	if !b.Locked() {
		return fmt.Errorf("memory locking: VirtualLock failed")
	}
	secret.RequireLock(true)
	return nil
}

var _ Platform = windowsPlatform{}
