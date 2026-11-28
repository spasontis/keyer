package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sioAFUnixGetPeerPID — SIO_AF_UNIX_GETPEERPID (afunix.h):
// _WSAIOR(IOC_VENDOR, 256), pid of the AF_UNIX socket peer.
const sioAFUnixGetPeerPID = 0x58000100

// PeerGuard — socket checks on Windows: the directory is not a link or a reparse
// point, is owned by the user, the DACL grants access to the directory
// only to the user, SYSTEM and administrators; the peer, by pid from
// SIO_AF_UNIX_GETPEERPID, runs as the same user.
type PeerGuard struct{}

// NewPeerGuard — checks for the process user.
func NewPeerGuard() PeerGuard { return PeerGuard{} }

func userSID() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid.Copy()
}

// defaultOwnerSID returns the token default owner (TOKEN_OWNER). In an
// elevated token it is BUILTIN\Administrators, so new objects are owned by
// that group instead of the user.
func defaultOwnerSID() (*windows.SID, error) {
	t := windows.GetCurrentProcessToken()
	var n uint32
	err := windows.GetTokenInformation(t, windows.TokenOwner, nil, 0, &n)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, err
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(t, windows.TokenOwner, &buf[0], n, &n); err != nil {
		return nil, err
	}
	owner := (*struct{ Owner *windows.SID })(unsafe.Pointer(&buf[0])).Owner
	return owner.Copy()
}

// ownerAllowed reports whether a directory owner is the user or the token
// default owner. Administrators are outside the threat model (acl_win.go).
func ownerAllowed(owner, user *windows.SID) bool {
	if owner == nil {
		return false
	}
	if owner.Equals(user) {
		return true
	}
	def, err := defaultOwnerSID()
	return err == nil && owner.Equals(def)
}

// CheckDir — directory, owner and DACL.
func (PeerGuard) CheckDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a directory or is a link", dir)
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a reparse point (link or junction)", dir)
	}
	user, err := userSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !ownerAllowed(owner, user) {
		return fmt.Errorf("directory %s owner is %v, expected %s or the token default owner", dir, owner, user)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return fmt.Errorf("directory %s has no DACL: access open to everyone", dir)
	}
	aces := make([]ACE, 0, dacl.AceCount)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &a); err != nil {
			return err
		}
		e := ACE{Type: a.Header.AceType, Flags: a.Header.AceFlags, Mask: uint32(a.Mask)}
		// Only simple ACEs keep the SID at SidStart.
		if e.Type == aceAccessAllowed || e.Type == aceAccessDenied {
			e.SID = (*windows.SID)(unsafe.Pointer(&a.SidStart)).String()
		}
		aces = append(aces, e)
	}
	if err := CheckDirACEs(aces, user.String()); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	return nil
}

// CheckPeer — the user of the peer process matches the current user.
func (PeerGuard) CheckPeer(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("connection is not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var pid uint32
	var ierr error
	if err := raw.Control(func(fd uintptr) {
		var n uint32
		ierr = windows.WSAIoctl(windows.Handle(fd), sioAFUnixGetPeerPID, nil, 0,
			(*byte)(unsafe.Pointer(&pid)), uint32(unsafe.Sizeof(pid)), &n, nil, 0)
		// Some Windows builds fill the pid but report 0 bytes returned. A
		// nonzero pid is accepted; the pid is then checked by its token.
		if ierr == nil && n != uint32(unsafe.Sizeof(pid)) && !(n == 0 && pid != 0) {
			ierr = fmt.Errorf("response of %d bytes", n)
		}
	}); err != nil {
		return err
	}
	if ierr != nil {
		return fmt.Errorf("SIO_AF_UNIX_GETPEERPID: %w", ierr)
	}
	if pid == 0 {
		return errors.New("peer pid not obtained")
	}
	return checkProcessUser(pid)
}

func checkProcessUser(pid uint32) error {
	user, err := userSID()
	if err != nil {
		return err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("peer process %d: %w", pid, err)
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("peer token %d: %w", pid, err)
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return err
	}
	if !tu.User.Sid.Equals(user) {
		return fmt.Errorf("peer %d runs as %s, expected %s", pid, tu.User.Sid, user)
	}
	return nil
}
