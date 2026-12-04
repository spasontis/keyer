package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spasontis/keyer/internal/ipc"
)

// keyer ssh runs ssh and repeats it after a fingerprint miss or a touch
// timeout that keyer askpass saw in that run, so the owner touches again
// on the same panel card instead of an agent rerunning the command. ssh
// does not repeat its key request itself, and askpass cannot: the request
// belongs to ssh.
//
// The repeat is safe: ssh exits with 255 when authentication failed, and
// then nothing ran on the server and ssh read nothing from its standard
// input (the session starts after authentication). Without askpass (a
// terminal, SSH_ASKPASS unset) nothing is written to the state file and
// ssh runs once, as without Keyer.
const (
	// envSSHState is the state file shared with keyer askpass.
	envSSHState = "KEYER_SSH_STATE"
	// envSSHRepeats is the number of repeats still allowed after this run.
	envSSHRepeats = "KEYER_SSH_REPEATS"
	// sshAuthFailed is the ssh exit code of a failed connection or login.
	sshAuthFailed = 255
	// envSSHNoTouch=1 runs ssh only over an open shared connection
	// (ControlMaster): without one keyer ssh exits with 255 and the key is
	// not asked. For reads an agent makes on its own, such as a fetch
	// before an answer.
	envSSHNoTouch = "KEYER_SSH_NO_TOUCH"
	// sshProbeTimeout bounds ssh -G and ssh -O check.
	sshProbeTimeout = 10 * time.Second
)

// sshState is what keyer askpass leaves for keyer ssh: the panel card to
// reuse, the result of the touch and whether the card still waits for the
// final state.
type sshState struct {
	ID    uint64 `json:"id,omitempty"`
	Shown bool   `json:"shown,omitempty"`
	State string `json:"state,omitempty"`
	Open  bool   `json:"open,omitempty"`
}

// ExitError carries the exit code of a program run by Keyer: main exits
// with it and prints nothing.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("exit status %d", e.Code) }

// SSH implements keyer ssh: ssh with args, repeated up to touchRepeats
// times after a fingerprint miss or a touch timeout. Standard input must be
// the process file: a copy through a pipe would read the data of the next
// run ahead.
func (a *App) SSH(ctx context.Context, args []string) error {
	prog, err := a.sshProgram()
	if err != nil {
		return err
	}
	cp := a.sshControlPath(ctx, prog, args)
	up := cp != "" && a.sshMasterUp(ctx, prog, cp)
	if a.getenv(envSSHNoTouch) == "1" {
		if !up {
			a.say("keyer ssh: no open shared connection; the key is not asked (%s=1)", envSSHNoTouch)
			return &ExitError{Code: sshAuthFailed}
		}
		// The connection may close before ssh reaches it: then ssh fails
		// instead of asking for a touch. Command line values come first.
		args = append([]string{"-o", "PubkeyAuthentication=no", "-o", "BatchMode=yes"}, args...)
	}
	// Without a connection ssh will ask the key: queue behind other key
	// requests, then look again, since the request ahead may have been
	// a connection to the same host.
	var lk *keyLock
	queue := !up && a.getenv(envSSHNoTouch) != "1"
	if queue {
		lk = a.lockKey(ctx)
		if lk != nil && cp != "" && a.sshMasterUp(ctx, prog, cp) {
			lk.release()
			lk = nil
			queue = false
		}
	}
	defer func() { lk.release() }()
	dir, err := os.MkdirTemp("", "keyer-ssh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "state")
	for i := 0; ; i++ {
		_ = os.Remove(path)
		started := time.Now()
		cmd := exec.CommandContext(ctx, prog, args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = a.In, a.Out, a.Err
		cmd.Env = append(os.Environ(), envSSHState+"="+path, envSSHRepeats+"="+strconv.Itoa(touchRepeats-i))
		// SIGTERM lets ssh close its connection; a kill follows if it hangs.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		var runErr error
		if lk == nil {
			runErr = cmd.Run()
		} else {
			runErr = a.runReleasing(cmd, lk, path, cp, started)
		}
		code := 0
		var ee *exec.ExitError
		switch {
		case errors.As(runErr, &ee):
			code = ee.ExitCode()
		case runErr != nil:
			return fmt.Errorf("ssh: %w", runErr)
		}
		st, _ := readSSHState(path)
		retry := code == sshAuthFailed && st.Open && i < touchRepeats && ctx.Err() == nil &&
			(st.State == ipc.AskMiss || st.State == ipc.AskTimeout)
		if retry {
			if st.State == ipc.AskMiss {
				a.say("Fingerprint not recognized: touch the key again")
			} else {
				a.say("No touch in time: touch the key")
			}
			select {
			case <-ctx.Done():
				retry = false
			case <-time.After(a.touchPause()):
			}
		}
		if retry {
			// The lock was let go when the key answered; a repeat asks the
			// key again and queues like the first run, or a request of
			// another session meets it at the key (device not found).
			if queue {
				lk.release()
				lk = a.lockKey(ctx)
			}
			continue
		}
		if st.Open {
			// askpass left the card for a repeat that does not come.
			state := ipc.AskFailed
			if code == 0 {
				state = ipc.AskOK
			}
			a.attachAsk(st.ID).update(state, 0)
		}
		if code != 0 {
			return &ExitError{Code: code}
		}
		return nil
	}
}

// runReleasing runs ssh holding the key lock until the key answered: the
// state file of keyer askpass has a final result, a new control socket
// appeared (authenticated without askpass, as in a terminal), askpassMax
// passed, or ssh ended. The session after authentication runs unlocked.
func (a *App) runReleasing(cmd *exec.Cmd, lk *keyLock, state, cp string, started time.Time) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(keyLockPoll)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			lk.release()
			return err
		case <-tick.C:
			if st, err := readSSHState(state); err == nil && !st.Open {
				lk.release()
			} else if cp != "" && socketSince(cp, started) {
				lk.release()
			} else if time.Since(started) > askpassMax {
				lk.release()
			}
		}
	}
}

// socketSince reports a socket at path made at or after t.
func socketSince(path string, t time.Time) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&os.ModeSocket != 0 && !fi.ModTime().Before(t.Truncate(time.Second))
}

// sshControlPath returns the shared connection socket ssh would use for
// args (ssh -G), "" when none is set or ssh cannot tell.
func (a *App) sshControlPath(ctx context.Context, prog string, args []string) string {
	pctx, cancel := context.WithTimeout(ctx, sshProbeTimeout)
	defer cancel()
	out, err := exec.CommandContext(pctx, prog, append([]string{"-G"}, args...)...).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "controlpath "); ok {
			v = strings.TrimSpace(v)
			if v == "none" || !filepath.IsAbs(v) {
				return ""
			}
			return v
		}
	}
	return ""
}

// sshMasterUp reports a live shared connection on the socket cp.
func (a *App) sshMasterUp(ctx context.Context, prog, cp string) bool {
	pctx, cancel := context.WithTimeout(ctx, sshProbeTimeout)
	defer cancel()
	return exec.CommandContext(pctx, prog, "-T", "-S", cp, "-O", "check", "keyer-check").Run() == nil
}

// sshProgram finds ssh in PATH, as the shell would, skipping Keyer itself:
// keyer-ssh linked as ssh in a directory ahead of the real ssh makes every
// ssh call of an agent repeat its touch. A name with a path that is Keyer
// itself is refused: it would run itself.
func (a *App) sshProgram() (string, error) {
	name := a.sshName
	if name == "" {
		name = "ssh"
	}
	self := ""
	if p, err := os.Executable(); err == nil {
		self, _ = filepath.EvalSymlinks(p)
	}
	isSelf := func(prog string) bool {
		p, err := filepath.EvalSymlinks(prog)
		return self != "" && err == nil && p == self
	}
	if strings.ContainsRune(name, filepath.Separator) {
		prog, err := exec.LookPath(name)
		if err != nil {
			return "", fmt.Errorf("ssh: %w", err)
		}
		if isSelf(prog) {
			return "", fmt.Errorf("ssh in PATH is Keyer itself: %s", prog)
		}
		return prog, nil
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		prog, err := exec.LookPath(filepath.Join(dir, name))
		if err != nil || isSelf(prog) {
			continue
		}
		return prog, nil
	}
	return "", fmt.Errorf("ssh: %s not found in PATH apart from Keyer itself", name)
}

// sshStatePath returns the state file of the keyer ssh run that started
// this askpass, or "" outside keyer ssh. The file must be in a directory
// that only its owner can enter (os.MkdirTemp makes it 0700).
func (a *App) sshStatePath() string {
	p := a.getenv(envSSHState)
	if p == "" || !filepath.IsAbs(p) || filepath.Base(p) != "state" {
		return ""
	}
	fi, err := os.Lstat(filepath.Dir(p))
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return ""
	}
	return p
}

// sshRepeats is the number of repeats keyer ssh still allows; 0 outside it.
func (a *App) sshRepeats() int {
	n, err := strconv.Atoi(a.getenv(envSSHRepeats))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func readSSHState(path string) (sshState, error) {
	var st sshState
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(b, &st)
	return st, err
}

func writeSSHState(path string, st sshState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
