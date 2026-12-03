package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/ipc"
)

// fakeSSH is an ssh stand-in. PLAN lists the runs as state:code; a state
// other than none is written to the state file as keyer askpass writes it,
// open while repeats are left. A run with code 0 copies stdin to stdout.
const fakeSSH = `#!/bin/sh
n=$(cat "$FAKE_DIR/n" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > "$FAKE_DIR/n"
echo "$KEYER_SSH_REPEATS" >> "$FAKE_DIR/repeats"
r=$(echo "$PLAN" | cut -d, -f"$n")
state=${r%%:*}
code=${r##*:}
if [ "$state" != none ]; then
  open=false
  if [ "$KEYER_SSH_REPEATS" -gt 0 ] && { [ "$state" = miss ] || [ "$state" = timeout ]; }; then
    open=true
  fi
  printf '{"state":"%s","open":%s}' "$state" "$open" > "$KEYER_SSH_STATE"
fi
if [ "$code" = 0 ]; then cat; fi
exit "$code"
`

func TestSSHRepeat(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	cases := []struct {
		name, plan string
		runs, code int
		repeats    string
	}{
		{"miss miss ok", "miss:255,miss:255,ok:0", 3, 0, "2 1 0"},
		{"timeout then ok", "timeout:255,ok:0", 2, 0, "2 1"},
		{"three misses", "miss:255,miss:255,miss:255", 3, 255, "2 1 0"},
		{"server refused after a touch", "ok:255", 1, 255, "2"},
		{"no askpass: terminal or connection reused", "none:255", 1, 255, "2"},
		{"pin: fingerprint blocked", "pin:255", 1, 255, "2"},
		{"miss, then another key logged in", "miss:0", 1, 0, "2"},
		{"remote command failed", "miss:1", 1, 1, "2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			dir := t.TempDir()
			script := filepath.Join(dir, "ssh")
			if err := os.WriteFile(script, []byte(fakeSSH), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("FAKE_DIR", dir)
			t.Setenv("PLAN", c.plan)
			in := filepath.Join(dir, "in")
			if err := os.WriteFile(in, []byte("pack data"), 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(in)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			var out bytes.Buffer
			e.a.In, e.a.Out, e.a.sshName = f, &out, script
			err = e.a.SSH(ctxT(t), []string{"-T", "git@host"})
			var ee *ExitError
			switch {
			case c.code == 0 && err != nil:
				t.Fatalf("error %v", err)
			case c.code != 0 && (!errors.As(err, &ee) || ee.Code != c.code):
				t.Fatalf("error %v, expected exit %d", err, c.code)
			}
			b, _ := os.ReadFile(filepath.Join(dir, "repeats"))
			if got := strings.Join(strings.Fields(string(b)), " "); got != c.repeats {
				t.Fatalf("runs with repeats %q, expected %q", got, c.repeats)
			}
			if c.code == 0 && out.String() != "pack data" {
				// Standard input reaches the successful run whole.
				t.Fatalf("stdout %q", out.String())
			}
		})
	}
}

func TestSSHCancelInPause(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	e := newEnv(t)
	dir := t.TempDir()
	script := filepath.Join(dir, "ssh")
	if err := os.WriteFile(script, []byte(fakeSSH), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_DIR", dir)
	t.Setenv("PLAN", "miss:255,ok:0")
	e.a.In, e.a.sshName, e.a.TouchPause = nil, script, time.Hour
	// Cancel once the pause has begun, not after a fixed sleep: under load
	// the first ssh run may still be going, and the cancel would kill it.
	paused := make(chan struct{})
	e.a.Err = signalWriter{paused}
	ctx, cancel := context.WithCancel(ctxT(t))
	done := make(chan error, 1)
	go func() { done <- e.a.SSH(ctx, nil) }()
	select {
	case <-paused:
	case <-time.After(5 * time.Second):
		t.Fatal("first run did not end in a miss")
	}
	cancel()
	select {
	case err := <-done:
		var ee *ExitError
		if !errors.As(err, &ee) || ee.Code != 255 {
			t.Fatalf("cancel in pause: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pause not ended by cancel")
	}
}

func TestSSHProgramRefusesSelf(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "ssh")
	if err := os.Symlink(self, link); err != nil {
		t.Fatal(err)
	}
	a := &App{sshName: link}
	if _, err := a.sshProgram(); err == nil || !strings.Contains(err.Error(), "Keyer itself") {
		t.Fatalf("self as ssh: %v", err)
	}
}

func TestSSHStatePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix modes")
	}
	private := t.TempDir()
	if err := os.Chmod(private, 0o700); err != nil {
		t.Fatal(err)
	}
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, want string
	}{
		{filepath.Join(private, "state"), filepath.Join(private, "state")},
		{filepath.Join(shared, "state"), ""},
		{filepath.Join(private, "other"), ""},
		{"state", ""},
		{"", ""},
	} {
		a := &App{Getenv: func(k string) string {
			if k == envSSHState {
				return c.path
			}
			return ""
		}}
		if got := a.sshStatePath(); got != c.want {
			t.Errorf("%q: %q, expected %q", c.path, got, c.want)
		}
	}
}

// TestAskpassUnderSSH: a miss with repeats left keeps the card waiting and
// tells keyer ssh to repeat; the repeat reuses the card; the last miss ends
// it as before.
func TestAskpassUnderSSH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix modes")
	}
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state")
	repeats := "2"
	e.a.Getenv = func(k string) string {
		switch k {
		case "SSH_ASKPASS_PROMPT":
			return "none"
		case envSSHState:
			return path
		case envSSHRepeats:
			return repeats
		}
		return ""
	}
	ch := e.follow()
	ctx := ctxT(t)
	sp := e.a.sshStatePath()
	if sp != path {
		t.Fatalf("state path %q", sp)
	}

	// First run: the card, then a miss with repeats left.
	tk, shown := e.a.beginAsk(ctx, "host", "agent")
	a := next(t, ch)
	e.a.askpassEnd(tk, sp, shown, ipc.AskMiss, 2)
	if b := next(t, ch); b.ID != a.ID || b.State != ipc.AskMiss || b.Left != 2 {
		t.Fatalf("miss: %+v", b)
	}
	st, err := readSSHState(path)
	if err != nil || !st.Open || st.ID != a.ID || st.State != ipc.AskMiss {
		t.Fatalf("state %+v, %v", st, err)
	}

	// Second run: the same card waits again; ssh ends askpass after a touch.
	repeats = "1"
	actx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- e.a.Askpass(actx, "Confirm user presence for key ED25519-SK SHA256:x") }()
	if b := next(t, ch); b.ID != a.ID || b.State != ipc.AskPending {
		t.Fatalf("repeat: %+v", b)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if b := next(t, ch); b.ID != a.ID || b.State != ipc.AskOK {
		t.Fatalf("repeat result: %+v", b)
	}
	if st, _ := readSSHState(path); st.Open || st.State != ipc.AskOK {
		t.Fatalf("state after ok %+v", st)
	}

	// No repeats left: a miss ends the card as without keyer ssh.
	repeats = "0"
	tk, shown = e.a.beginAsk(ctx, "host", "agent")
	c := next(t, ch)
	e.a.askpassEnd(tk, sp, shown, ipc.AskMiss, 1)
	if b := next(t, ch); b.ID != c.ID || b.State != ipc.AskMiss {
		t.Fatalf("last miss: %+v", b)
	}
	if b := next(t, ch); b.ID != c.ID || b.State != ipc.AskFailed {
		t.Fatalf("last miss end: %+v", b)
	}
	if st, _ := readSSHState(path); st.Open {
		t.Fatalf("state after last miss %+v", st)
	}
}

// signalWriter closes ch on the first write: the line said before the pause.
type signalWriter struct{ ch chan struct{} }

func (w signalWriter) Write(p []byte) (int, error) {
	select {
	case <-w.ch:
	default:
		close(w.ch)
	}
	return len(p), nil
}
