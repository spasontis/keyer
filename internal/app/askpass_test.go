package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
)

func TestSSHSubject(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"/opt/homebrew/bin/ssh", "-o", "SendEnv=GIT_PROTOCOL", "git@gitlab.example.org", "git-receive-pack 'g/r.git'"}, "gitlab.example.org · push"},
		{[]string{"ssh", "-T", "git@github.com", "git-upload-pack 'u/r.git'"}, "github.com · fetch"},
		{[]string{"ssh", "-p22", "-vT", "-i", "/k", "prod-alias"}, "prod-alias"},
		{[]string{"ssh", "-l", "app", "--", "ssh://u@h.example:2222", "ls"}, "h.example"},
		{[]string{"ssh", "-oControlPath=none", "host"}, "host"},
		{[]string{"ssh", "-p"}, "SSH"},
		{[]string{"bash", "host"}, "SSH"},
		{nil, "SSH"},
	}
	for _, c := range cases {
		if got := sshSubject(c.args); got != c.want {
			t.Errorf("%q: %q, want %q", c.args, got, c.want)
		}
	}
}

func dev(path string, retries int) fido.Counters {
	return fido.Counters{Device: fido.Device{Path: path, VID: 0x1050, PID: 0x0406}, UVRetries: retries}
}

func TestTouchResult(t *testing.T) {
	seen := map[string]int{"1050:0406": 3}
	cases := []struct {
		name   string
		c      []fido.Counters
		seen   map[string]int
		waited time.Duration
		state  string
		left   int
	}{
		{"success restores the maximum", []fido.Counters{dev("a", 3)}, seen, time.Second, ipc.AskOK, 0},
		{"miss", []fido.Counters{dev("a", 2)}, seen, time.Second, ipc.AskMiss, 2},
		{"blocked", []fido.Counters{dev("a", 0)}, seen, time.Second, ipc.AskPIN, 0},
		{"second key at maximum", []fido.Counters{dev("b", 3), dev("a", 1)}, seen, time.Second, ipc.AskMiss, 1},
		{"timeout", []fido.Counters{dev("a", 3)}, seen, 30 * time.Second, ipc.AskTimeout, 0},
		{"maximum unknown", []fido.Counters{dev("a", 2)}, nil, time.Second, ipc.AskOK, 0},
		{"no counters", nil, seen, time.Second, ipc.AskOK, 0},
		{"key without the counter", []fido.Counters{dev("a", -1)}, seen, time.Second, ipc.AskOK, 0},
		{"blocked, maximum unknown", []fido.Counters{dev("a", 0)}, nil, time.Second, ipc.AskPIN, 0},
		// Two keys: b kept 2 from an earlier miss, a is touched and answers.
		{"other key lower from before", []fido.Counters{dev("a", 3), dev("b", 2)}, map[string]int{"1050:0406": 3, "dev a": 3, "dev b": 2}, time.Second, ipc.AskOK, 0},
		{"other key blocked from before", []fido.Counters{dev("a", 3), dev("b", 0)}, map[string]int{"1050:0406": 3, "dev a": 3, "dev b": 0}, time.Second, ipc.AskOK, 0},
		{"miss on the second key", []fido.Counters{dev("a", 3), dev("b", 1)}, map[string]int{"1050:0406": 3, "dev a": 3, "dev b": 2}, time.Second, ipc.AskMiss, 1},
	}
	for _, c := range cases {
		s, l := touchResult(c.c, c.seen, c.waited)
		if s != c.state || l != c.left {
			t.Errorf("%s: %s %d", c.name, s, l)
		}
	}
}

func TestSeenRetries(t *testing.T) {
	e := newEnv(t)
	e.must(e.p.layout.EnsureDirs())
	if got := e.a.seenRetries([]fido.Counters{dev("a", 3)}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	if got := e.a.seenRetries([]fido.Counters{dev("a", 2)}); got["1050:0406"] != 3 {
		t.Fatalf("%v", got)
	}
	// A lower count does not lower the maximum; the device keeps its last count.
	if got := e.a.seenRetries(nil); got["1050:0406"] != 3 || got["dev a"] != 2 {
		t.Fatalf("%v", got)
	}
	// A device no longer inserted is forgotten.
	if got := e.a.seenRetries([]fido.Counters{dev("b", 3)}); got["dev a"] != 2 {
		t.Fatalf("%v", got)
	}
	if got := e.a.seenRetries(nil); got["dev b"] != 3 {
		t.Fatalf("%v", got)
	} else if _, ok := got["dev a"]; ok {
		t.Fatalf("removed device kept: %v", got)
	}
}

func TestAskpassRefusesQuestions(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	e.a.Getenv = func(k string) string {
		if k == "SSH_ASKPASS_PROMPT" {
			return "confirm"
		}
		return ""
	}
	ch := e.follow()
	ctx := ctxT(t)
	if err := e.a.Askpass(ctx, "Are you sure you want to continue connecting (yes/no)?"); !errors.Is(err, ErrAskpassRefused) {
		t.Fatal(err)
	}
	e.a.Getenv = func(string) string { return "" }
	if err := e.a.Askpass(ctx, "Enter PIN for ED25519-SK key /k: "); !errors.Is(err, ErrAskpassRefused) {
		t.Fatal(err)
	}
	// Only the PIN question reaches the panel.
	a := next(t, ch)
	if b := next(t, ch); b.ID != a.ID || b.State != ipc.AskPIN {
		t.Fatalf("%+v", b)
	}
}

func TestAskpassTouch(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	e.a.Getenv = func(k string) string {
		if k == "SSH_ASKPASS_PROMPT" {
			return "none"
		}
		return ""
	}
	ch := e.follow()
	ctx, cancel := context.WithCancel(ctxT(t))
	done := make(chan error, 1)
	go func() { done <- e.a.Askpass(ctx, "Confirm user presence for key ED25519-SK SHA256:x") }()
	a := next(t, ch)
	if a.State != ipc.AskPending {
		t.Fatalf("%+v", a)
	}
	// ssh ends askpass with SIGTERM once the key answered.
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if b := next(t, ch); b.ID != a.ID || b.State != ipc.AskOK {
		t.Fatalf("%+v", b)
	}
}
