package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/procargs"
)

// OpenSSH runs SSH_ASKPASS for a FIDO key touch with
// SSH_ASKPASS_PROMPT=none and ends it with SIGTERM once the key answered,
// whatever the answer (readpass.c, notify_start and notify_complete). The
// result is not passed, so keyer askpass reads the key after the answer.
// It does not read the key before: ssh starts its own key request right
// after starting askpass, and a second request at that moment can make the
// key answer ssh with a busy error.
const (
	// askpassMax ends a touch request that ssh never ended.
	askpassMax = 2 * time.Minute
	// askpassTimeout is the wait after which an answer is a timeout: a
	// YubiKey ends the touch wait after about 30 s.
	askpassTimeout = 25 * time.Second
	// countersTimeout bounds the key read: ssh waits for askpass to exit.
	countersTimeout = 2 * time.Second
)

// ErrAskpassRefused is the answer to a passphrase, PIN or host key question:
// Keyer takes no secrets from ssh, and ssh fails as it does without a
// terminal.
var ErrAskpassRefused = errors.New("keyer askpass answers touch prompts only: run ssh in a terminal for a PIN, a passphrase or a host key question")

// Askpass implements keyer askpass, set as SSH_ASKPASS with
// SSH_ASKPASS_REQUIRE=force in the agent environment: the touch request of
// ssh goes to the request panel with its result.
func (a *App) Askpass(ctx context.Context, prompt string) error {
	subject := sshSubject(parentArgs())
	if a.getenv("SSH_ASKPASS_PROMPT") != "none" {
		if strings.Contains(prompt, "PIN") {
			t, shown := a.beginAsk(ctx, subject, a.source())
			t.update(ipc.AskPIN, 0)
			if !shown {
				a.notify(ctx, subject+": PIN required, run ssh in a terminal")
			}
		}
		return ErrAskpassRefused
	}
	// Under keyer ssh a repeat reuses the card of the first run.
	statePath := a.sshStatePath()
	var prev sshState
	if statePath != "" {
		prev, _ = readSSHState(statePath)
	}
	var t *touchAsk
	shown := prev.Shown
	if prev.Open {
		t = a.attachAsk(prev.ID)
		t.update(ipc.AskPending, 0)
	}
	if t == nil {
		t, shown = a.beginAsk(ctx, subject, a.source())
	}
	if !shown {
		a.notify(ctx, TouchText(subject))
	}
	start := time.Now()
	wctx, cancel := context.WithTimeout(ctx, askpassMax)
	<-wctx.Done()
	cancel()
	if ctx.Err() == nil {
		// Not ended by ssh within askpassMax: ssh hangs or is gone.
		t.update(ipc.AskTimeout, 0)
		return nil
	}
	waited := time.Since(start)
	var c []fido.Counters
	if waited < askpassTimeout {
		c = a.counters(context.WithoutCancel(ctx))
	}
	state, left := touchResult(c, a.seenRetries(c), waited)
	a.askpassEnd(t, statePath, shown, state, left)
	return nil
}

// askpassEnd reports the result of one ssh key request. Under keyer ssh
// with repeats left, a miss or a timeout leaves the card waiting: ssh exits
// and keyer ssh runs it again. Otherwise the card gets its final state.
func (a *App) askpassEnd(t *touchAsk, statePath string, shown bool, state string, left int) {
	st := sshState{Shown: shown, State: state}
	if t != nil {
		st.ID = t.id
	}
	if statePath != "" && a.sshRepeats() > 0 && (state == ipc.AskMiss || state == ipc.AskTimeout) {
		if state == ipc.AskMiss {
			t.update(ipc.AskMiss, left)
		}
		st.Open = true
		if writeSSHState(statePath, st) == nil {
			return
		}
		st.Open = false
	}
	if statePath != "" {
		_ = writeSSHState(statePath, st)
	}
	if state == ipc.AskMiss {
		// ssh does not repeat the key request: a miss ends this one. The
		// panel gets the miss with the attempts left, then the end.
		t.update(ipc.AskMiss, left)
		state, left = ipc.AskFailed, 0
	}
	t.update(state, left)
}

// counters reads the key counters; nil without them (another backend, no
// key, a tool error).
func (a *App) counters(ctx context.Context) []fido.Counters {
	auth, err := a.listedAuthenticator()
	if err != nil {
		return nil
	}
	r, ok := auth.(fido.CounterReader)
	if !ok {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, countersTimeout)
	defer cancel()
	c, err := r.Counters(cctx)
	if err != nil {
		return nil
	}
	return c
}

func modelKey(d fido.Device) string { return fmt.Sprintf("%04x:%04x", d.VID, d.PID) }

// deviceKey is the key of one inserted device in the counts file: its
// path, which stays the same while the key is inserted.
func deviceKey(d fido.Device) string { return "dev " + d.Path }

// seenRetries returns the counts seen before: for each key model the
// highest fingerprint attempts count (a success restores the key maximum,
// so the highest count seen is the maximum after the first success), and
// for each inserted device the count of the last read. It records the new
// ones. A file error leaves the counts unknown.
func (a *App) seenRetries(c []fido.Counters) map[string]int {
	l, err := a.layout()
	if err != nil {
		return nil
	}
	seen := map[string]int{}
	if b, err := os.ReadFile(l.UVRetries()); err == nil {
		if json.Unmarshal(b, &seen) != nil {
			seen = map[string]int{}
		}
	}
	prev := map[string]int{}
	for k, v := range seen {
		prev[k] = v
	}
	changed := false
	for k := range seen {
		// Devices no longer inserted: a path is reused by the next key.
		if strings.HasPrefix(k, "dev ") && c != nil {
			delete(seen, k)
			changed = true
		}
	}
	for _, x := range c {
		k := modelKey(x.Device)
		if x.UVRetries > seen[k] {
			seen[k] = x.UVRetries
			changed = true
		}
		if x.UVRetries >= 0 {
			if old, ok := prev[deviceKey(x.Device)]; !ok || old != x.UVRetries {
				changed = true
			}
			seen[deviceKey(x.Device)] = x.UVRetries
		}
	}
	if changed {
		if b, err := json.Marshal(seen); err == nil {
			tmp := l.UVRetries() + ".tmp"
			if os.WriteFile(tmp, b, 0o600) == nil {
				_ = os.Rename(tmp, l.UVRetries())
			}
		}
	}
	return prev
}

// touchResult tells the result of a touch from the keys read after it: no
// fingerprint attempts left is a blocked fingerprint, a count lower than
// before is a miss; a device blocked already at the last read is not
// reported again. Before is the count of the last read of that device;
// for a device not read before, the highest count seen for its model. So
// with two keys inserted, a key that kept a lower count from an earlier
// miss is not a new miss when the other key is touched. A long wait is a
// timeout.
func touchResult(c []fido.Counters, seen map[string]int, waited time.Duration) (string, int) {
	if waited >= askpassTimeout {
		return ipc.AskTimeout, 0
	}
	for _, x := range c {
		before, known := seen[deviceKey(x.Device)]
		if !known {
			before = seen[modelKey(x.Device)]
		}
		switch {
		case x.UVRetries == 0 && !(known && before == 0):
			return ipc.AskPIN, 0
		case x.UVRetries > 0 && x.UVRetries < before:
			return ipc.AskMiss, x.UVRetries
		}
	}
	return ipc.AskOK, 0
}

// parentArgs returns the arguments of the parent process (ssh).
func parentArgs() []string {
	args, err := procargs.Of(os.Getppid())
	if err != nil {
		return nil
	}
	return args
}

// sshValueFlags are the ssh options that take a value (ssh(1) synopsis).
const sshValueFlags = "BbcDEeFIiJLlmOoPpQRSWw"

// sshSubject names the SSH destination for the panel: the host without
// the user and port, and "push" or "fetch" for a git command.
func sshSubject(args []string) string {
	if len(args) == 0 || !strings.Contains(filepath.Base(args[0]), "ssh") {
		return "SSH"
	}
	host := ""
	var rest []string
	for i := 1; i < len(args); i++ {
		s := args[i]
		if s == "--" {
			if i+1 < len(args) {
				host, rest = args[i+1], args[i+2:]
			}
			break
		}
		if len(s) > 1 && s[0] == '-' {
			// -p22 or -vT: the value is attached, or the last letter takes
			// the next argument.
			for j := 1; j < len(s); j++ {
				if strings.IndexByte(sshValueFlags, s[j]) >= 0 {
					if j == len(s)-1 {
						i++
					}
					break
				}
			}
			continue
		}
		host, rest = s, args[i+1:]
		break
	}
	if host == "" {
		return "SSH"
	}
	host = strings.TrimPrefix(host, "ssh://")
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	for _, r := range rest {
		switch {
		case strings.HasPrefix(r, "git-receive-pack"):
			return host + " · push"
		case strings.HasPrefix(r, "git-upload-pack"):
			return host + " · fetch"
		}
	}
	return host
}

// Requests implements keyer requests: the touch requests as the watcher
// sees them, a line per change, until interrupted. With asJSON the lines
// are ipc.Ask objects for the request panel.
func (a *App) Requests(ctx context.Context, asJSON bool) error {
	l, err := a.layout()
	if err != nil {
		return err
	}
	cl, err := a.watcher(l)
	if err != nil {
		return err
	}
	err = cl.Follow(ctx, func(r ipc.Response) error {
		if r.Ask == nil {
			return nil
		}
		if asJSON {
			b, err := json.Marshal(r.Ask)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Out, "%s\n", b)
			return err
		}
		line := fmt.Sprintf("%s #%d %s %s (%s)", time.Now().Format("15:04:05"), r.Ask.ID, r.Ask.State, r.Ask.Subject, r.Ask.Source)
		if r.Ask.Left > 0 {
			line += fmt.Sprintf(", %d fingerprint attempts left", r.Ask.Left)
		}
		_, err := fmt.Fprintln(a.Out, line)
		return err
	})
	if ctx.Err() != nil {
		return nil
	}
	return err
}
