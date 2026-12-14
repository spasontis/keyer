// Package closer runs the close sequence: clients, services, holders of vault
// files, vault, SSH, screen. A failed step is journaled with result error,
// the following steps still run; the screen lock always runs.
package closer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/vault"
)

// ErrNotImplemented — the platform part is not wired in.
var ErrNotImplemented = errors.New("not implemented on this OS")

// Proc — a process of the current user.
type Proc struct {
	PID int
	Exe string // full program path
}

// Procs — processes of the current uid. Processes of other uids are neither returned
// nor touched; matching is by full program path, not by name.
type Procs interface {
	// Find — processes whose program matches one of the paths.
	Find(ctx context.Context, exes []string) ([]Proc, error)
	// Holders — processes holding files or a working directory inside dir.
	Holders(ctx context.Context, dir string) ([]Proc, error)
	// Terminate — graceful termination: SIGTERM, WM_CLOSE on Windows.
	Terminate(p Proc) error
	// Kill — forced: SIGKILL, TerminateProcess on Windows.
	Kill(p Proc) error
	// Alive — the process is still alive and runs the same program.
	Alive(p Proc) bool
}

// Locker — screen lock: loginctl lock-session, pmset displaysleepnow,
// LockWorkStation.
type Locker interface {
	Lock(ctx context.Context) error
}

// Runner runs an external program with an argument array, without a shell.
type Runner interface {
	Run(ctx context.Context, argv []string) error
}

// Tools — absolute program paths for the SSH and GnuPG steps. Empty means
// the step is skipped (SSH) or fails (GnuPG, when a vault holds a GnuPG home).
type Tools struct {
	SSH    string
	SSHAdd string
	// GPG is used by keyer gpg open to import the derived key.
	GPG string
	// GPGConf stops the gpg-agent of a GnuPG home inside a vault.
	GPGConf string
}

// Service — a service for step 2.
type Service struct {
	Name  string
	Stop  []string
	Match []string
}

// Group — the clients, services and vaults of places with one sensitivity
// level.
type Group struct {
	Clients  []string // client program paths
	Services []Service
	Vaults   []vault.Vault
}

// Plan — what to close. Groups run in order, each one completely (clients,
// services, vaults) before the next starts: the caller orders them by
// descending sensitivity level.
type Plan struct {
	Reason string
	Groups []Group
	// SSHControlDirs — ControlPath directories; sockets in them are closed.
	SSHControlDirs []string
	// GPGHomes — GnuPG homes outside the vaults (keyer gpg open without a
	// place): their agents are stopped and the homes removed after the
	// groups, before the SSH step.
	GPGHomes []string
	// AgentClear — ssh-add -D.
	AgentClear bool
	// LockScreen — screen lock.
	LockScreen bool
	// LockFirst — screen lock as the first step.
	LockFirst bool
}

// Vaults returns the vaults of all groups in order.
func (p Plan) Vaults() []vault.Vault {
	var out []vault.Vault
	for _, g := range p.Groups {
		out = append(out, g.Vaults...)
	}
	return out
}

// Close steps for the journal and the report.
const (
	StepLock     = "screen"
	StepClients  = "clients"
	StepServices = "services"
	StepHolders  = "holders"
	StepVault    = "vault"
	StepSSH      = "ssh"
	StepGPG      = "gpg"
)

// StepResult — step result.
type StepResult struct {
	Step string
	Name string
	Err  error
}

// Report — close result.
type Report struct {
	Steps []StepResult
	// Failed — vaults that did not confirm close (FAILED).
	Failed []string
}

// Err — an error if at least one step failed.
func (r *Report) Err() error {
	var msgs []string
	for _, s := range r.Steps {
		if s.Err != nil {
			n := s.Step
			if s.Name != "" {
				n += " " + s.Name
			}
			msgs = append(msgs, fmt.Sprintf("%s: %v", n, s.Err))
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return errors.New(strings.Join(msgs, "; "))
}

// Closer executes a plan. Zero timeouts are replaced with defaults.
type Closer struct {
	Procs   Procs
	Locker  Locker
	Runner  Runner
	Tools   Tools
	Journal journal.Writer
	Log     io.Writer

	// Grace — pause between graceful and forced termination (3 s).
	Grace time.Duration
	// StepTimeout — timeout of one step (5 s).
	StepTimeout time.Duration
	// Total — timeout of the client and service steps of one group (15 s,
	// estimate). Vault, SSH and screen are not included: each vault has its
	// own VaultTotal, SSH and screen have StepTimeout, so slow clients do not
	// take time from unmounting.
	Total time.Duration
	// VaultTotal — timeout of graceful close and holders for one vault (10 s).
	// Forced close and the check after it each get StepTimeout
	// beyond this timeout, even if it has expired.
	VaultTotal time.Duration
	// Poll — process wait poll interval.
	Poll time.Duration
}

func (c *Closer) defaults() {
	if c.Grace == 0 {
		c.Grace = 3 * time.Second
	}
	if c.StepTimeout == 0 {
		c.StepTimeout = 5 * time.Second
	}
	if c.Total == 0 {
		c.Total = 15 * time.Second
	}
	if c.VaultTotal == 0 {
		c.VaultTotal = 10 * time.Second
	}
	if c.Poll == 0 {
		c.Poll = 100 * time.Millisecond
	}
	if c.Journal == nil {
		c.Journal = journal.Discard{}
	}
}

func (c *Closer) logf(format string, a ...any) {
	if c.Log != nil {
		fmt.Fprintf(c.Log, format+"\n", a...)
	}
}

func (c *Closer) record(rep *Report, step, name string, err error) {
	rep.Steps = append(rep.Steps, StepResult{Step: step, Name: name, Err: err})
	e := journal.Entry{Event: journal.CloseStep, Step: step, Place: name, Result: journal.ResultOK}
	if err != nil {
		e.Result = journal.ResultError
		e.Detail = err.Error()
		c.logf("error: close, step %s %s: %v", step, name, err)
	}
	_ = c.Journal.Write(e)
}

// MaxDuration — upper bound of Close for a plan with the given number of
// groups and vaults: Total per group for clients and services, VaultTotal
// and two StepTimeout per vault, SSH, screen. The GnuPG step runs inside
// VaultTotal.
func (c *Closer) MaxDuration(groups, vaults int) time.Duration {
	c.defaults()
	return time.Duration(groups)*c.Total + time.Duration(vaults)*(c.VaultTotal+2*c.StepTimeout) + 2*c.StepTimeout
}

// Close executes the plan. Returns the report; step errors are in it, not
// in the return value: the close is not interrupted.
//
// Cancellation and deadline of ctx limit only the client and service steps. Vaults, SSH and
// screen get their own timeouts from context.WithoutCancel(ctx): an expired overall
// deadline or an interrupted command does not leave a vault mounted.
func (c *Closer) Close(ctx context.Context, p Plan) *Report {
	c.defaults()
	base := context.WithoutCancel(ctx)
	rep := &Report{}
	_ = c.Journal.Write(journal.Entry{Event: journal.CloseStart, Detail: p.Reason})

	if p.LockScreen && p.LockFirst {
		c.lock(rep)
	}
	// Service labels are numbered through the whole plan.
	next := 0
	for _, g := range p.Groups {
		c.closeGroup(ctx, base, rep, g, &next)
	}
	for _, home := range p.GPGHomes {
		c.closeGPGHome(base, rep, home)
	}
	if len(p.SSHControlDirs) > 0 || p.AgentClear {
		sctx, scancel := context.WithTimeout(base, c.StepTimeout)
		err := c.closeSSH(sctx, p.SSHControlDirs, p.AgentClear)
		scancel()
		c.record(rep, StepSSH, "", err)
	}
	if p.LockScreen && !p.LockFirst {
		c.lock(rep)
	}
	res := journal.ResultOK
	detail := ""
	if err := rep.Err(); err != nil {
		res, detail = journal.ResultError, err.Error()
	}
	_ = c.Journal.Write(journal.Entry{Event: journal.CloseDone, Result: res, Detail: detail})
	return rep
}

// closeGroup closes the clients, services and vaults of one group. Clients
// and services share Total from ctx; vaults get their own timeouts from base.
func (c *Closer) closeGroup(parent, base context.Context, rep *Report, g Group, next *int) {
	ctx, cancel := context.WithTimeout(parent, c.Total)
	defer cancel()
	c.stepProcs(ctx, rep, StepClients, "", func(sctx context.Context) ([]Proc, error) {
		return c.find(sctx, g.Clients)
	})
	// Service names and stop program output are settings data from the vault.
	// The journal and the report, stored outside the vault, get the service number in
	// settings.json order and the exit code without stderr.
	for _, s := range g.Services {
		s := s
		label := ServiceLabel(*next)
		*next++
		if len(s.Stop) > 0 {
			sctx, scancel := context.WithTimeout(ctx, c.StepTimeout)
			err := c.run(sctx, s.Stop)
			scancel()
			if err != nil {
				c.record(rep, StepServices, label+" stop", redactRun(err))
			}
		}
		c.stepProcs(ctx, rep, StepServices, label, func(sctx context.Context) ([]Proc, error) {
			return c.find(sctx, s.Match)
		})
	}
	for _, v := range g.Vaults {
		vctx, vcancel := context.WithTimeout(base, c.VaultTotal)
		c.closeVault(vctx, base, rep, v)
		vcancel()
	}
}

// ServiceLabel — service name in the journal and the report: number in
// settings.json order, starting at one.
func ServiceLabel(i int) string { return fmt.Sprintf("service-%d", i+1) }

// RunError — a program exited with an error. Error with stderr output goes
// to the terminal; the journal outside the vault gets Redacted.
type RunError struct {
	Prog   string // program name without directory
	Err    error
	Stderr string // first 512 bytes of stderr
}

func (e *RunError) Error() string {
	if e.Stderr != "" {
		return fmt.Sprintf("%s: %v: %s", e.Prog, e.Err, e.Stderr)
	}
	return fmt.Sprintf("%s: %v", e.Prog, e.Err)
}

func (e *RunError) Unwrap() error { return e.Err }

// redactRun — the error without program name and stderr: only the exit code or
// the start failure.
func redactRun(err error) error {
	var re *RunError
	if errors.As(err, &re) {
		return fmt.Errorf("stop program: %v", re.Err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("stop program: %w", context.DeadlineExceeded)
	}
	return errors.New("stop program: failed")
}

func (c *Closer) lock(rep *Report) {
	ctx, cancel := context.WithTimeout(context.Background(), c.StepTimeout)
	defer cancel()
	var err error
	if c.Locker == nil {
		err = ErrNotImplemented
	} else {
		err = c.Locker.Lock(ctx)
	}
	c.record(rep, StepLock, "", err)
}

func (c *Closer) find(ctx context.Context, exes []string) ([]Proc, error) {
	if len(exes) == 0 {
		return nil, nil
	}
	if c.Procs == nil {
		return nil, ErrNotImplemented
	}
	return c.Procs.Find(ctx, exes)
}

func (c *Closer) run(ctx context.Context, argv []string) error {
	if c.Runner == nil {
		return ErrNotImplemented
	}
	return c.Runner.Run(ctx, argv)
}

// stepProcs — graceful termination, Grace pause, forced termination.
func (c *Closer) stepProcs(ctx context.Context, rep *Report, step, name string, list func(context.Context) ([]Proc, error)) {
	sctx, cancel := context.WithTimeout(ctx, c.StepTimeout)
	defer cancel()
	procs, err := list(sctx)
	if err != nil {
		c.record(rep, step, name, err)
		return
	}
	if len(procs) == 0 {
		c.record(rep, step, name, nil)
		return
	}
	c.record(rep, step, name, c.terminate(sctx, procs))
}

func (c *Closer) terminate(ctx context.Context, procs []Proc) error {
	var errs []error
	for _, p := range procs {
		if err := c.Procs.Terminate(p); err != nil && c.Procs.Alive(p) {
			errs = append(errs, fmt.Errorf("pid %d: %w", p.PID, err))
		}
	}
	deadline := time.Now().Add(c.Grace)
	for time.Now().Before(deadline) && anyAlive(c.Procs, procs) {
		select {
		case <-ctx.Done():
			deadline = time.Now()
		case <-time.After(c.Poll):
		}
	}
	killed := false
	for _, p := range procs {
		if !c.Procs.Alive(p) {
			continue
		}
		killed = true
		if err := c.Procs.Kill(p); err != nil && c.Procs.Alive(p) {
			errs = append(errs, fmt.Errorf("pid %d: %w", p.PID, err))
		}
	}
	// SIGKILL is not delivered instantly: the next step starts once
	// the processes have actually exited, otherwise they still hold vault files.
	if killed {
		deadline = time.Now().Add(KillWait)
		for time.Now().Before(deadline) && anyAlive(c.Procs, procs) {
			select {
			case <-ctx.Done():
				deadline = time.Now()
			case <-time.After(c.Poll):
			}
		}
		for _, p := range procs {
			if c.Procs.Alive(p) {
				errs = append(errs, fmt.Errorf("pid %d: still alive after forced termination", p.PID))
			}
		}
	}
	return errors.Join(errs...)
}

// KillWait — timeout for confirming forced termination.
const KillWait = time.Second

func anyAlive(ps Procs, procs []Proc) bool {
	for _, p := range procs {
		if ps.Alive(p) {
			return true
		}
	}
	return false
}

// ErrStuck — the vault did not confirm close.
var ErrStuck = errors.New("vault did not confirm close: FAILED")

// closeVault — graceful close; if busy, holders and a retry; then
// forced; the result is checked by polling State. ctx bounds the graceful
// attempts and holders; forced close and the final check
// each get StepTimeout from base, even if ctx has expired.
//
// A locked vault also goes through Close: the backend restores mode 0500
// on the empty mount point if an interrupted open left 0700.
func (c *Closer) closeVault(ctx, base context.Context, rep *Report, v vault.Vault) {
	name := v.Name()
	st, err := c.vaultState(ctx, v)
	if err == nil && st == vault.StateClosed {
		c.record(rep, StepVault, name, c.vaultClose(ctx, v, false))
		return
	}
	c.closeGPG(ctx, rep, v)
	var errs []error
	if err := c.vaultClose(ctx, v, false); err == nil && c.closed(ctx, v) {
		c.record(rep, StepVault, name, nil)
		return
	} else if err != nil {
		errs = append(errs, err)
	}
	c.stepProcs(ctx, rep, StepHolders, name, func(sctx context.Context) ([]Proc, error) {
		if c.Procs == nil {
			return nil, ErrNotImplemented
		}
		return c.Procs.Holders(sctx, v.MountPoint())
	})
	if err := c.vaultClose(ctx, v, false); err == nil && c.closed(ctx, v) {
		c.record(rep, StepVault, name, nil)
		return
	} else if err != nil {
		errs = append(errs, err)
	}
	if err := c.vaultClose(base, v, true); err != nil {
		errs = append(errs, err)
	}
	if c.closed(base, v) {
		c.record(rep, StepVault, name, nil)
		return
	}
	rep.Failed = append(rep.Failed, name)
	c.record(rep, StepVault, name, errors.Join(append([]error{ErrStuck}, errs...)...))
}

func (c *Closer) vaultState(ctx context.Context, v vault.Vault) (vault.State, error) {
	sctx, cancel := context.WithTimeout(ctx, c.StepTimeout)
	defer cancel()
	return v.State(sctx)
}

func (c *Closer) vaultClose(ctx context.Context, v vault.Vault, force bool) error {
	sctx, cancel := context.WithTimeout(ctx, c.StepTimeout)
	defer cancel()
	return v.Close(sctx, force)
}

func (c *Closer) closed(ctx context.Context, v vault.Vault) bool {
	st, err := c.vaultState(ctx, v)
	return err == nil && st == vault.StateClosed
}

// RetryStuck retries forced close of FAILED vaults every interval
// until all are closed or ctx ends. Returns the remaining ones.
func (c *Closer) RetryStuck(ctx context.Context, vs []vault.Vault, interval time.Duration) []vault.Vault {
	c.defaults()
	left := vs
	for len(left) > 0 {
		var next []vault.Vault
		for _, v := range left {
			_ = c.vaultClose(ctx, v, true)
			if !c.closed(ctx, v) {
				next = append(next, v)
			}
		}
		left = next
		if len(left) == 0 {
			break
		}
		select {
		case <-ctx.Done():
			return left
		case <-time.After(interval):
		}
	}
	return nil
}

// ExecRunner runs a program via os/exec. The environment is inherited:
// ssh-add needs SSH_AUTH_SOCK; Keyer keeps no secrets in the environment.
type ExecRunner struct{}

// Run — runs argv[0] by absolute path, without a shell.
func (ExecRunner) Run(ctx context.Context, argv []string) error {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return errors.New("command is empty or path is not absolute")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var stderr limitedBuf
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("%w: %v", ctx.Err(), err)
		}
		return &RunError{Prog: filepath.Base(argv[0]), Err: err, Stderr: strings.TrimSpace(string(stderr.b))}
	}
	return nil
}

type limitedBuf struct{ b []byte }

func (l *limitedBuf) Write(p []byte) (int, error) {
	if room := 512 - len(l.b); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		l.b = append(l.b, p[:room]...)
	}
	return len(p), nil
}
