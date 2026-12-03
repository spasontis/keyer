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
	dir, err := os.MkdirTemp("", "keyer-ssh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "state")
	for i := 0; ; i++ {
		_ = os.Remove(path)
		cmd := exec.CommandContext(ctx, prog, args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = a.In, a.Out, a.Err
		cmd.Env = append(os.Environ(), envSSHState+"="+path, envSSHRepeats+"="+strconv.Itoa(touchRepeats-i))
		// SIGTERM lets ssh close its connection; a kill follows if it hangs.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		runErr := cmd.Run()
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

// sshProgram finds ssh in PATH, as the shell would, and refuses Keyer
// itself: keyer-ssh linked as ssh would run itself.
func (a *App) sshProgram() (string, error) {
	name := a.sshName
	if name == "" {
		name = "ssh"
	}
	prog, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("ssh: %w", err)
	}
	self, err := os.Executable()
	if err == nil {
		s, err1 := filepath.EvalSymlinks(self)
		p, err2 := filepath.EvalSymlinks(prog)
		if err1 == nil && err2 == nil && s == p {
			return "", fmt.Errorf("ssh in PATH is Keyer itself: %s", prog)
		}
	}
	return prog, nil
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
