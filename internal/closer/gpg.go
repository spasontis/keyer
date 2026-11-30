package closer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spasontis/keyer/internal/vault"
)

// closeGPG runs before the unmount of an open vault that holds a GnuPG
// home: the derived OpenPGP key lives in its gpg-agent and in
// private-keys-v1.d, and the agent keeps its sockets in the home. Stopping
// the agent first, then removing the home, leaves neither the key in memory
// nor a file in the vault for the next open, and nothing holding the mount.
// ctx is the vault timeout (VaultTotal): the step takes from the graceful
// close, not from the bound of the whole sequence.
func (c *Closer) closeGPG(vctx context.Context, rep *Report, v vault.Vault) {
	home := vault.GPGHome(v.MountPoint())
	if _, err := os.Lstat(home); errors.Is(err, os.ErrNotExist) {
		return
	}
	ctx, cancel := context.WithTimeout(vctx, c.StepTimeout)
	defer cancel()
	c.record(rep, StepGPG, v.Name(), StopGPG(ctx, c.Runner, c.Tools.GPGConf, home))
}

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
		errs = append(errs, errors.New("gpgconf path is not set or not absolute"))
	case r == nil:
		errs = append(errs, ErrNotImplemented)
	default:
		if _, err := os.Lstat(home); err == nil {
			if err := r.Run(ctx, []string{gpgconf, "--homedir", home, "--kill", "all"}); err != nil {
				errs = append(errs, fmt.Errorf("gpgconf --kill: %w", err))
			}
		}
	}
	if err := os.RemoveAll(home); err != nil {
		errs = append(errs, fmt.Errorf("GnuPG home not removed: %w", err))
	}
	return errors.Join(errs...)
}
