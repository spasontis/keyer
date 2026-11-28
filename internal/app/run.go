package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/vault"
)

// Run implements keyer run <client> [args]: a client starts only from an
// open vault whose mount point is mounted, whose vault label matches the
// header and whose client links point inside the mount point.
func (a *App) Run(ctx context.Context, client string, extra []string) error {
	if err := config.ValidName(client); err != nil {
		return err
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	names, err := l.Places()
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range names {
		p, h, err := a.placeWithHeader(l, n)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
			continue
		}
		st, err := p.v.State(ctx)
		if err != nil || st != vault.StateOpen {
			continue
		}
		s, err := config.LoadSettings(vault.SettingsPath(p.v.MountPoint()))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: settings: %w", n, err))
			continue
		}
		c, ok := s.Client(client)
		if !ok {
			continue
		}
		if err := vault.CheckID(p.v.MountPoint(), h.VaultID); err != nil {
			return fmt.Errorf("%s: %w; not started", n, err)
		}
		if err := CheckLinks(p.v.MountPoint(), c.Links); err != nil {
			return fmt.Errorf("%s: %w; not started", n, err)
		}
		argv := append(append([]string(nil), c.Exec...), extra...)
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start %s: %w", client, err)
		}
		pid := cmd.Process.Pid
		_ = cmd.Process.Release()
		a.say("ok: %s started from %s, pid %d", client, n, pid)
		return nil
	}
	if len(errs) > 0 {
		return errors.Join(append([]error{fmt.Errorf("client %q not found in open vaults", client)}, errs...)...)
	}
	return fmt.Errorf("client %q not found in open vaults", client)
}

// CheckLinks verifies that each client path is a symlink to exactly its
// target inside the mount point and that the target exists. Otherwise the
// client would create an unencrypted profile.
func CheckLinks(mount string, links []config.Link) error {
	for _, ln := range links {
		want := filepath.Join(mount, ln.Target)
		got, err := os.Readlink(ln.Path)
		if err != nil {
			return fmt.Errorf("link %s: %w", ln.Path, err)
		}
		if filepath.Clean(got) != want {
			return fmt.Errorf("link %s does not point into the vault", ln.Path)
		}
		if _, err := os.Stat(want); err != nil {
			return fmt.Errorf("link target %s: %w", ln.Path, err)
		}
	}
	return nil
}
