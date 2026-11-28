package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// PeerGuard — socket checks on Linux: the directory belongs to the user and
// is closed to others, the peer runs as the same uid (SO_PEERCRED).
type PeerGuard struct {
	// UID — expected user; -1 means the process user.
	UID int
}

// NewPeerGuard — checks for the process user.
func NewPeerGuard() PeerGuard { return PeerGuard{UID: -1} }

func (g PeerGuard) uid() uint32 {
	if g.UID < 0 {
		return uint32(os.Getuid())
	}
	return uint32(g.UID)
}

// CheckDir — a directory, not a link; owned by the user; no access for group
// or others.
func (g PeerGuard) CheckDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("directory owner unknown")
	}
	if st.Uid != g.uid() {
		return fmt.Errorf("directory %s owner is uid %d, expected %d", dir, st.Uid, g.uid())
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("directory %s is accessible to group or others: %04o", dir, fi.Mode().Perm())
	}
	return nil
}

// CheckPeer — the peer uid from SO_PEERCRED matches the expected one.
func (g PeerGuard) CheckPeer(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("connection is not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("SO_PEERCRED: %w", serr)
	}
	if cred.Uid != g.uid() {
		return fmt.Errorf("peer uid %d, expected %d", cred.Uid, g.uid())
	}
	return nil
}
