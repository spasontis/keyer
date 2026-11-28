package closer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fake loginctl and dbus-send log calls to a file; behavior is set by
// flag files in the test directory.
const fakeLoginctl = `#!/bin/sh
echo "loginctl $*" >> "$D/log"
case "$1" in
show-user) [ -e "$D/nodisplay" ] && { echo ""; exit 0; }; echo "c2" ;;
lock-session) [ -e "$D/lockfail" ] && { echo "Failed to issue method call" >&2; exit 1; }; [ -e "$D/hint" ] && : > "$D/locked"; exit 0 ;;
show-session) [ -e "$D/locked" ] && echo yes || echo no ;;
*) exit 2 ;;
esac
`

const fakeDBusSend = `#!/bin/sh
echo "dbus-send $*" >> "$D/log"
[ -e "$D/dbusfail" ] && { echo "Error org.freedesktop.DBus.Error.ServiceUnknown" >&2; exit 1; }
exit 0
`

type lockEnv struct {
	d string
	l *SessionLocker
}

func newLockEnv(t *testing.T, flags ...string) *lockEnv {
	t.Helper()
	d := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(d, name)
		body = strings.Replace(body, "#!/bin/sh\n", fmt.Sprintf("#!/bin/sh\nD=%q\n", d), 1)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, f := range flags {
		os.WriteFile(filepath.Join(d, f), nil, 0o600)
	}
	l, err := NewSessionLocker(write("loginctl", fakeLoginctl), write("dbus-send", fakeDBusSend))
	if err != nil {
		t.Fatal(err)
	}
	l.UID = 4242
	l.SessionID = ""
	l.Confirm, l.Poll = 200*time.Millisecond, 20*time.Millisecond
	return &lockEnv{d: d, l: l}
}

func (e *lockEnv) log() string {
	b, _ := os.ReadFile(filepath.Join(e.d, "log"))
	return string(b)
}

func TestSessionLockerConfirmed(t *testing.T) {
	e := newLockEnv(t, "hint")
	if err := e.l.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	log := e.log()
	for _, want := range []string{"loginctl show-user 4242 -p Display --value", "loginctl lock-session c2", "loginctl show-session c2 -p LockedHint --value"} {
		if !strings.Contains(log, want) {
			t.Fatalf("no %q in\n%s", want, log)
		}
	}
	if strings.Contains(log, "dbus-send") {
		t.Fatal("fallback used despite confirmed lock")
	}
}

func TestSessionLockerFallback(t *testing.T) {
	ctx := context.Background()
	t.Run("no confirmation, dbus", func(t *testing.T) {
		e := newLockEnv(t)
		if err := e.l.Lock(ctx); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(e.log(), "org.freedesktop.ScreenSaver.Lock") {
			t.Fatal("no fallback")
		}
	})
	t.Run("no confirmation and no dbus", func(t *testing.T) {
		e := newLockEnv(t, "dbusfail")
		err := e.l.Lock(ctx)
		if err == nil || !strings.Contains(err.Error(), "not confirmed") {
			t.Fatalf("error %v", err)
		}
	})
	t.Run("lock-session failed", func(t *testing.T) {
		e := newLockEnv(t, "lockfail", "dbusfail")
		err := e.l.Lock(ctx)
		if err == nil || !strings.Contains(err.Error(), "Failed to issue") || !strings.Contains(err.Error(), "ServiceUnknown") {
			t.Fatalf("error %v", err)
		}
	})
	t.Run("no graphical session, id from environment", func(t *testing.T) {
		e := newLockEnv(t, "nodisplay", "hint")
		e.l.SessionID = "7"
		if err := e.l.Lock(ctx); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(e.log(), "loginctl lock-session 7") {
			t.Fatal("id from XDG_SESSION_ID not used")
		}
	})
	t.Run("no session at all", func(t *testing.T) {
		e := newLockEnv(t, "nodisplay")
		if err := e.l.Lock(ctx); err != nil {
			t.Fatalf("D-Bus without session: %v", err)
		}
		if strings.Contains(e.log(), "lock-session") {
			t.Fatal("lock-session without id")
		}
		e2 := newLockEnv(t, "nodisplay", "dbusfail")
		e2.l.DBusSend = ""
		if err := e2.l.Lock(ctx); err == nil {
			t.Fatal("success without session and without D-Bus")
		}
	})
	t.Run("invalid id", func(t *testing.T) {
		e := newLockEnv(t, "nodisplay")
		e.l.SessionID = "1; rm"
		e.l.DBusSend = ""
		if err := e.l.Lock(ctx); err == nil {
			t.Fatal("id with a space accepted")
		}
	})
}

func TestNewSessionLockerPaths(t *testing.T) {
	if _, err := NewSessionLocker("loginctl", ""); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := NewSessionLocker("/usr/bin/loginctl", "dbus-send"); err == nil {
		t.Fatal("relative dbus-send accepted")
	}
}
