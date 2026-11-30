package closer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// closeSSH closes ssh master connections: `ssh -O exit -S <socket> x` for
// each socket in the ControlPath directories, then `ssh-add -D`. Windows has no
// ControlMaster, the directories are empty, only ssh-add -D remains.
func (c *Closer) closeSSH(ctx context.Context, dirs []string, agent bool) error {
	var errs []error
	if len(dirs) > 0 {
		if c.Tools.SSH == "" || !filepath.IsAbs(c.Tools.SSH) {
			errs = append(errs, errors.New("ssh path is not set or not absolute"))
		} else {
			// Directories and socket names (usually with host names) are settings
			// data from the vault: the journal gets the directory number and the count
			// of sockets left open.
			for i, d := range dirs {
				socks, err := ControlSockets(d)
				if err != nil {
					c.logf("error: ControlPath directory %d: %v", i+1, err)
					errs = append(errs, fmt.Errorf("ControlPath directory %d not read", i+1))
					continue
				}
				failed := 0
				for _, s := range socks {
					if !c.exitMaster(ctx, s) {
						failed++
					}
				}
				if failed > 0 {
					errs = append(errs, fmt.Errorf("ssh -O exit: ControlPath directory %d, sockets not closed %d of %d", i+1, failed, len(socks)))
				}
			}
		}
	}
	if agent {
		if c.Tools.SSHAdd == "" || !filepath.IsAbs(c.Tools.SSHAdd) {
			errs = append(errs, errors.New("ssh-add path is not set or not absolute"))
		} else if err := c.run(ctx, []string{c.Tools.SSHAdd, "-D"}); err != nil {
			errs = append(errs, fmt.Errorf("ssh-add -D: %w", err))
		}
	}
	return errors.Join(errs...)
}

// SocketTimeout bounds one `ssh -O exit`: a hung master must not use up the
// SSH step for the other sockets and ssh-add -D.
const SocketTimeout = time.Second

// exitMaster stops the master behind one socket. If `ssh -O exit` fails (a
// stale socket after kill -9 or a crash, a mux protocol mismatch, a hang),
// the socket file is removed: a master without its socket serves no new
// session, and the next ssh asks for the key. Reports whether the socket
// is gone.
func (c *Closer) exitMaster(ctx context.Context, sock string) bool {
	sctx, cancel := context.WithTimeout(ctx, SocketTimeout)
	err := c.run(sctx, []string{c.Tools.SSH, "-O", "exit", "-S", sock, "x"})
	cancel()
	if err == nil {
		return true
	}
	if rerr := os.Remove(sock); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return false
	}
	c.logf("error: ssh -O exit failed, socket file removed")
	return true
}

// ControlSockets — sockets in a ControlPath directory, non-recursive.
// A missing directory gives an empty list.
func ControlSockets(dir string) ([]string, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("ControlPath directory is not absolute: %q", dir)
	}
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.Type()&os.ModeSocket != 0 {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}
