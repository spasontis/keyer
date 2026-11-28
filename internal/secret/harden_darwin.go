//go:build darwin

package secret

import (
	"fmt"
	"sync"

	"golang.org/x/sys/unix"
)

// ProcessHardener is process hardening on macOS: RLIMIT_CORE=0 (no core
// file) and ptrace(PT_DENY_ATTACH) (a debugger cannot attach via ptrace).
// Registered with SetHardener in platform.
//
// WARNING: PT_DENY_ATTACH does not block task_for_pid from the same user;
// signing with the hardened runtime (codesign -o runtime) does.
//
// WARNING: PT_DENY_ATTACH is irreversible until the process exits; running
// under a debugger after it terminates the process. Harden is therefore
// called by commands, not at package load.
type ProcessHardener struct{}

var (
	hardenOnce sync.Once
	hardenErr  error
)

// Harden runs once per process; a repeated call returns the result of the
// first one.
func (ProcessHardener) Harden() error {
	hardenOnce.Do(func() { hardenErr = hardenDarwin() })
	return hardenErr
}

func hardenDarwin() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("RLIMIT_CORE=0: %w", err)
	}
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &rl); err != nil {
		return fmt.Errorf("RLIMIT_CORE: %w", err)
	}
	if rl.Cur != 0 || rl.Max != 0 {
		return fmt.Errorf("RLIMIT_CORE not zeroed: %d/%d", rl.Cur, rl.Max)
	}
	if err := unix.PtraceDenyAttach(); err != nil {
		return fmt.Errorf("PT_DENY_ATTACH: %w", err)
	}
	return nil
}
