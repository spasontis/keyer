//go:build darwin

package closer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Screen lock program paths on macOS.
const (
	PMSetPath       = "/usr/bin/pmset"
	SysadminctlPath = "/usr/sbin/sysadminctl"
)

// PMSetLocker turns the display off (pmset displaysleepnow). The screen is locked only
// if the setting requires a password immediately after display sleep; so after
// turning the display off the delay is checked (sysadminctl -screenLock status), and
// a confirmed delay or a disabled password is a step error.
type PMSetLocker struct {
	// PMSet and Sysadminctl — absolute paths; empty means the system ones.
	PMSet       string
	Sysadminctl string
}

var _ Locker = PMSetLocker{}

// Screen lock check errors.
var (
	ErrScreenLockOff     = errors.New("display off, but no password is required after sleep")
	ErrScreenLockDelayed = errors.New("display off, but the password is required only after a delay")
	// ErrScreenLockUnknown — sysadminctl did not respond or the response was not parsed:
	// the display is off, but the lock is not confirmed. FAILED counts as LOCKED: this is
	// a step error, not a success.
	ErrScreenLockUnknown = errors.New("display off, but screen lock not confirmed: sysadminctl -screenLock status not parsed")
)

// Lock turns the display off and checks the password setting. If the check is unavailable or
// the output is not parsed, ErrScreenLockUnknown: the display is off, the lock is not
// confirmed.
func (l PMSetLocker) Lock(ctx context.Context) error {
	pm := l.PMSet
	if pm == "" {
		pm = PMSetPath
	}
	if err := (ExecRunner{}).Run(ctx, []string{pm, "displaysleepnow"}); err != nil {
		return err
	}
	return l.Check(ctx)
}

// Check — checks the password-after-display-sleep setting without turning the display off
// (keyer check). nil means the password is required immediately.
func (l PMSetLocker) Check(ctx context.Context) error {
	sa := l.Sysadminctl
	if sa == "" {
		sa = SysadminctlPath
	}
	out, err := screenLockStatus(ctx, sa)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrScreenLockUnknown, err)
	}
	return ScreenLockErr(out)
}

func screenLockStatus(ctx context.Context, path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("path is not absolute: %q", path)
	}
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, "-screenLock", "status")
	cmd.Env = []string{"LC_ALL=C"}
	out := &limitedBuf{}
	cmd.Stdout = out
	cmd.Stderr = out // sysadminctl writes the result to stderr
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return out.b, nil
}

var lockDelay = regexp.MustCompile(`screenLock delay is ([0-9]+) seconds`)

// ScreenLockErr parses the output of sysadminctl -screenLock status:
// "screenLock delay is immediate" gives nil; "screenLock is off" gives
// ErrScreenLockOff; "screenLock delay is N seconds" gives ErrScreenLockDelayed;
// anything else gives ErrScreenLockUnknown.
func ScreenLockErr(out []byte) error {
	s := string(out)
	switch {
	case strings.Contains(s, "screenLock delay is immediate"):
		return nil
	case strings.Contains(s, "screenLock is off"):
		return ErrScreenLockOff
	}
	if m := lockDelay.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		if n == 0 {
			return nil
		}
		return fmt.Errorf("%w: %d s", ErrScreenLockDelayed, n)
	}
	return ErrScreenLockUnknown
}
