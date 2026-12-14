package closer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/vault"
)

// closeGPG runs before the unmount of an open vault that holds a GnuPG
// home: the derived OpenPGP key lives in its gpg-agent and in
// private-keys-v1.d, and the agent keeps its sockets in the home. Stopping
// the agent first, then removing the home, leaves neither the key in memory
// nor a file in the vault for the next open, and nothing holding the mount.
// ctx is the vault timeout (VaultTotal): the step takes from the graceful
// close, not from the bound of the whole sequence.
//
// The file calls inside the mount run in a goroutine bounded by ctx: a hung
// FUSE or disk image blocks Lstat and RemoveAll in the kernel, and the
// context does not interrupt a system call. Without the bound a stuck vault
// would stop the sequence before the forced unmount and the screen lock.
func (c *Closer) closeGPG(vctx context.Context, rep *Report, v vault.Vault) {
	ctx, cancel := context.WithTimeout(vctx, c.StepTimeout)
	defer cancel()
	home := vault.GPGHome(v.MountPoint())
	done := make(chan error, 1)
	go func() {
		if _, err := os.Lstat(home); errors.Is(err, os.ErrNotExist) {
			done <- errNoGPGHome
			return
		}
		done <- StopGPG(ctx, c.Runner, c.Tools.GPGConf, home)
	}()
	select {
	case err := <-done:
		if errors.Is(err, errNoGPGHome) {
			return
		}
		c.recordGPG(rep, v.Name(), err)
	case <-ctx.Done():
		c.recordGPG(rep, v.Name(), fmt.Errorf("GnuPG home step: %w", ctx.Err()))
	}
}

// SessionGPG is the report and journal name of a GnuPG home outside the
// vaults.
const SessionGPG = "session"

// closeGPGHome stops the agent of a GnuPG home outside the vaults and
// removes the home. A missing home is nothing to record: no key was opened
// since the last close. The home is on tmpfs, so no FUSE hang applies; the
// step is still bounded by StepTimeout through gpgconf.
func (c *Closer) closeGPGHome(base context.Context, rep *Report, home string) {
	if _, err := os.Lstat(home); errors.Is(err, os.ErrNotExist) {
		return
	}
	ctx, cancel := context.WithTimeout(base, c.StepTimeout)
	defer cancel()
	c.recordGPG(rep, SessionGPG, StopGPG(ctx, c.Runner, c.Tools.GPGConf, home))
}

// recordGPG keeps the full error in the report and on stderr, and writes
// only GPGDetail to the journal: the journal lies outside the vault, and
// gpg errors carry paths inside it and key IDs (design §7).
func (c *Closer) recordGPG(rep *Report, name string, err error) {
	rep.Steps = append(rep.Steps, StepResult{Step: StepGPG, Name: name, Err: err})
	e := journal.Entry{Event: journal.CloseStep, Step: StepGPG, Place: name, Result: journal.ResultOK}
	if err != nil {
		e.Result, e.Detail = journal.ResultError, GPGDetail(err)
		c.logf("error: close, step %s %s: %v", StepGPG, name, err)
	}
	_ = c.Journal.Write(e)
}

var (
	// ErrGPGConf — gpgconf did not stop the daemons of the GnuPG home.
	ErrGPGConf = errors.New("gpgconf --kill failed")
	// ErrGPGHome — the GnuPG home was not removed.
	ErrGPGHome = errors.New("GnuPG home not removed")
)

// GPGDetail is the journal form of a GnuPG error: fixed words only, no
// paths, key IDs, fingerprints or gpg output.
func GPGDetail(err error) string {
	var parts []string
	if errors.Is(err, context.DeadlineExceeded) {
		parts = append(parts, "timeout")
	}
	if errors.Is(err, ErrGPGConf) {
		parts = append(parts, ErrGPGConf.Error())
	}
	if errors.Is(err, ErrGPGHome) {
		parts = append(parts, ErrGPGHome.Error())
	}
	if len(parts) == 0 {
		return "failed"
	}
	return strings.Join(parts, "; ")
}

// errNoGPGHome — the vault holds no GnuPG home: nothing to stop or record.
var errNoGPGHome = errors.New("no GnuPG home")

// StopGPG stops the GnuPG daemons of home (gpgconf --kill all: gpg-agent,
// and keyboxd, dirmngr or scdaemon if gpg started them there) and removes
// home. The home is removed even when gpgconf fails: an agent whose socket
// is gone serves no client.
func StopGPG(ctx context.Context, r Runner, gpgconf, home string) error {
	if !filepath.IsAbs(home) {
		return fmt.Errorf("GnuPG home is not absolute: %q", home)
	}
	var errs []error
	switch {
	case gpgconf == "" || !filepath.IsAbs(gpgconf):
		errs = append(errs, fmt.Errorf("%w: path is not set or not absolute", ErrGPGConf))
	case r == nil:
		errs = append(errs, ErrNotImplemented)
	default:
		if _, err := os.Lstat(home); err == nil {
			if err := r.Run(ctx, []string{gpgconf, "--homedir", home, "--kill", "all"}); err != nil {
				errs = append(errs, fmt.Errorf("%w: %w", ErrGPGConf, err))
			}
		}
	}
	if err := os.RemoveAll(home); err != nil {
		errs = append(errs, fmt.Errorf("%w: %w", ErrGPGHome, err))
	}
	return errors.Join(errs...)
}
