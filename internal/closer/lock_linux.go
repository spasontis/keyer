package closer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SessionLocker locks the graphical session of the user.
//
//  1. Session: the user's Display from loginctl show-user (graphical
//     session of the uid), otherwise XDG_SESSION_ID. A systemd user service
//     is not part of a session, so loginctl lock-session without an id does not
//     work from it.
//  2. loginctl lock-session <session>: logind locks the caller's session without
//     polkit.
//  3. Confirmation: LockedHint=yes (set by GNOME, KDE and other desktops).
//     Without confirmation, the D-Bus fallback
//     org.freedesktop.ScreenSaver.Lock.
//
// An error means the screen may be unlocked: the step is journaled with result error.
type SessionLocker struct {
	Loginctl string // absolute path of loginctl
	DBusSend string // absolute path of dbus-send; empty means no fallback
	UID      int
	// SessionID — XDG_SESSION_ID of the process; fallback session id.
	SessionID string
	// Confirm — wait for LockedHint (1.5 s); Poll is the poll interval (100 ms).
	Confirm, Poll time.Duration
	// Env — program environment; nil means the process environment (dbus-send needs
	// DBUS_SESSION_BUS_ADDRESS).
	Env []string
}

// NewSessionLocker — screen lock for the process user.
func NewSessionLocker(loginctl, dbusSend string) (*SessionLocker, error) {
	if !filepath.IsAbs(loginctl) || (dbusSend != "" && !filepath.IsAbs(dbusSend)) {
		return nil, errors.New("loginctl or dbus-send path is not absolute")
	}
	return &SessionLocker{Loginctl: loginctl, DBusSend: dbusSend, UID: os.Getuid(), SessionID: os.Getenv("XDG_SESSION_ID")}, nil
}

func validSession(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func (l *SessionLocker) output(ctx context.Context, argv ...string) (string, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if l.Env != nil {
		cmd.Env = l.Env
	}
	var out, errb bytes.Buffer
	cmd.Stdout = &limitedWriterL{w: &out, n: 4096}
	cmd.Stderr = &limitedWriterL{w: &errb, n: 512}
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			return "", fmt.Errorf("%s: %w: %s", filepath.Base(argv[0]), err, msg)
		}
		return "", fmt.Errorf("%s: %w", filepath.Base(argv[0]), err)
	}
	return strings.TrimSpace(out.String()), nil
}

// Session — graphical session id.
func (l *SessionLocker) Session(ctx context.Context) (string, error) {
	s, err := l.output(ctx, l.Loginctl, "show-user", strconv.Itoa(l.UID), "-p", "Display", "--value")
	if err == nil && validSession(s) {
		return s, nil
	}
	if validSession(l.SessionID) {
		return l.SessionID, nil
	}
	if err == nil {
		err = errors.New("no graphical session")
	}
	return "", fmt.Errorf("user session not found: %w", err)
}

// Lock locks the screen.
func (l *SessionLocker) Lock(ctx context.Context) error {
	var errs []error
	sent := false
	sess, err := l.Session(ctx)
	if err != nil {
		errs = append(errs, err)
	} else if _, err := l.output(ctx, l.Loginctl, "lock-session", sess); err != nil {
		errs = append(errs, err)
	} else {
		sent = true
		if l.confirmed(ctx, sess) {
			return nil
		}
	}
	unconfirmed := errors.New("lock not confirmed: LockedHint is not yes")
	if l.DBusSend == "" {
		if sent {
			return unconfirmed
		}
		return errors.Join(errs...)
	}
	_, err = l.output(ctx, l.DBusSend, "--session", "--print-reply", "--reply-timeout=2000",
		"--dest=org.freedesktop.ScreenSaver", "/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver.Lock")
	if err == nil {
		return nil
	}
	if sent {
		return fmt.Errorf("%w; fallback: %v", unconfirmed, err)
	}
	return errors.Join(append(errs, err)...)
}

func (l *SessionLocker) confirmed(ctx context.Context, sess string) bool {
	wait, poll := l.Confirm, l.Poll
	if wait == 0 {
		wait = 1500 * time.Millisecond
	}
	if poll == 0 {
		poll = 100 * time.Millisecond
	}
	deadline := time.Now().Add(wait)
	for {
		s, err := l.output(ctx, l.Loginctl, "show-session", sess, "-p", "LockedHint", "--value")
		if err == nil && s == "yes" {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(poll):
		}
	}
}

type limitedWriterL struct {
	w *bytes.Buffer
	n int
}

func (l *limitedWriterL) Write(p []byte) (int, error) {
	n := len(p)
	if l.n > 0 {
		q := p
		if len(q) > l.n {
			q = q[:l.n]
		}
		l.n -= len(q)
		l.w.Write(q)
	}
	return n, nil
}

var _ Locker = (*SessionLocker)(nil)
