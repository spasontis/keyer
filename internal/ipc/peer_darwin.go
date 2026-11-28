//go:build darwin

package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// xucredVersion — XUCRED_VERSION from sys/ucred.h.
const xucredVersion = 0

// PeerGuard — watcher socket checks on macOS: the directory belongs to
// the user and is closed to others, the peer has the same uid per
// LOCAL_PEERCRED.
type PeerGuard struct{}

// CheckDir — dir is not a link, is a directory, owned by the process euid, mode without
// group and other permissions.
func (PeerGuard) CheckDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s: not a directory or a link", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: owner unknown", dir)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s: owner uid %d, process uid %d", dir, st.Uid, os.Geteuid())
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s: mode %04o, 0700 required", dir, perm)
	}
	return nil
}

// CheckPeer — the peer uid from getsockopt(SOL_LOCAL, LOCAL_PEERCRED)
// matches the process euid. A connection not over AF_UNIX is refused.
func (PeerGuard) CheckPeer(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("connection is not a local socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var (
		cred *unix.Xucred
		cerr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return err
	}
	if cerr != nil {
		return fmt.Errorf("LOCAL_PEERCRED: %w", cerr)
	}
	return checkXucred(cred, os.Geteuid())
}

func checkXucred(cred *unix.Xucred, uid int) error {
	if cred == nil {
		return errors.New("LOCAL_PEERCRED: empty response")
	}
	if cred.Version != xucredVersion {
		return fmt.Errorf("LOCAL_PEERCRED: version %d", cred.Version)
	}
	if int(cred.Uid) != uid {
		return fmt.Errorf("peer uid %d, process uid %d", cred.Uid, uid)
	}
	return nil
}
