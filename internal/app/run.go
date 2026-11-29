package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/vault"
)

// Run implements keyer run <client> [args] and keyer run <place>/<client>
// [args]. A client starts only from an open vault whose mount point is
// mounted, whose vault label matches the header and whose client links
// point inside the mount point. Without a place the client is searched in
// the open vaults; with a place a closed vault is opened first (RunIn).
func (a *App) Run(ctx context.Context, target string, extra []string) error {
	if place, client, ok := strings.Cut(target, "/"); ok {
		return a.RunIn(ctx, place, client, extra)
	}
	client := target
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
		return a.startClient(n, p, h, c, extra)
	}
	if len(errs) > 0 {
		return errors.Join(append([]error{fmt.Errorf("client %q not found in open vaults", client)}, errs...)...)
	}
	return fmt.Errorf("client %q not found in open vaults", client)
}

// RunIn implements keyer run <place>/<client> [args]: the place is opened
// as by keyer open --if-closed (key touch, journal, watcher registration,
// timers), then the client starts from the settings of that place. The
// settings are inside the vault, so a closed place cannot be searched for
// the client: the place is named. A failed or cancelled open starts nothing.
func (a *App) RunIn(ctx context.Context, place, client string, extra []string) error {
	if err := config.ValidPlace(place); err != nil {
		return err
	}
	if err := config.ValidName(client); err != nil {
		return err
	}
	if err := a.Open(ctx, place, OpenOptions{IfClosed: true}); err != nil {
		return fmt.Errorf("open %s: %w; %s not started", place, err, client)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w; %s not started", err, client)
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	p, h, err := a.placeWithHeader(l, place)
	if err != nil {
		return err
	}
	st, err := p.v.State(ctx)
	if err != nil || st != vault.StateOpen {
		return fmt.Errorf("%s: vault is %v after open; %s not started", place, st, client)
	}
	s, err := config.LoadSettings(vault.SettingsPath(p.v.MountPoint()))
	if err != nil {
		return fmt.Errorf("%s: settings: %w", place, err)
	}
	c, ok := s.Client(client)
	if !ok {
		return fmt.Errorf("client %q not found in %s", client, place)
	}
	return a.startClient(place, p, h, c, extra)
}

// startClient checks the vault label and the links, then starts the client
// detached, without a shell.
func (a *App) startClient(n string, p *place, h *keyslot.Header, c *config.Client, extra []string) error {
	if err := vault.CheckID(p.v.MountPoint(), h.VaultID); err != nil {
		return fmt.Errorf("%s: %w; not started", n, err)
	}
	if err := CheckLinks(p.v.MountPoint(), c.Links); err != nil {
		return fmt.Errorf("%s: %w; not started", n, err)
	}
	argv := append(append([]string(nil), c.Exec...), extra...)
	if a.Start != nil {
		return a.Start(argv)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", c.Name, err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	a.say("ok: %s started from %s, pid %d", c.Name, n, pid)
	return nil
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
