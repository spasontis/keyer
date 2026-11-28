//go:build darwin

package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// Mount point modes: a closed mount point is not writable, so a client
// cannot create an unencrypted profile in the empty directory; 0700 before attach.
const (
	closedMode os.FileMode = 0o500
	openMode   os.FileMode = 0o700
)

// mountTypes are the sparsebundle volume file systems.
var mountTypes = map[string]bool{"apfs": true, "hfs": true}

// MountInfo describes what is mounted at a directory, per statfs.
type MountInfo struct {
	Mounted bool   // the directory is the root of a mounted file system
	FSType  string // f_fstypename
	From    string // f_mntfromname, /dev/diskNsM
	Owner   uint32 // f_owner, uid of the user who mounted it
}

// canonPath returns the path with links resolved; on error, the cleaned path.
func canonPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// Statfs returns the mount at dir. A file system root is identified
// by f_mntonname equal to the directory.
func Statfs(dir string) (MountInfo, error) {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return MountInfo{}, err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(real, &st); err != nil {
		return MountInfo{}, fmt.Errorf("statfs %s: %w", dir, err)
	}
	on := unix.ByteSliceToString(st.Mntonname[:])
	return MountInfo{
		Mounted: on == real,
		FSType:  unix.ByteSliceToString(st.Fstypename[:]),
		From:    unix.ByteSliceToString(st.Mntfromname[:]),
		Owner:   st.Owner,
	}, nil
}

// checkOwnDir checks for a directory, not a link, owned by the process uid.
func checkOwnDir(dir string) (os.FileInfo, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("%s: not a directory or a link", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return nil, fmt.Errorf("%s: not owned by the Keyer user", dir)
	}
	return fi, nil
}

// ensureMountDir creates a closed mount point with mode 0500 or checks an existing one.
func ensureMountDir(mount string) error {
	if err := os.Mkdir(mount, closedMode); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if _, err := checkOwnDir(mount); err != nil {
		return err
	}
	return os.Chmod(mount, closedMode)
}

// prepareMount runs before attach: the mount point is own, not mounted, empty
// (nothing may be written unencrypted to a closed mount point), mode 0700.
func prepareMount(mount string) error {
	if _, err := checkOwnDir(mount); err != nil {
		return err
	}
	mi, err := Statfs(mount)
	if err != nil {
		return err
	}
	if mi.Mounted {
		return fmt.Errorf("%s: mount point already mounted (%s)", mount, mi.From)
	}
	f, err := os.Open(mount)
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(names) > 0 {
		return fmt.Errorf("%s: closed mount point has files (%s); open canceled", mount, names[0])
	}
	return os.Chmod(mount, openMode)
}

// restoreMount runs after close or a failed attach: if the mount point is not
// mounted, it gets mode 0500.
func restoreMount(mount string) error {
	mi, err := Statfs(mount)
	if err != nil {
		return err
	}
	if mi.Mounted {
		return nil
	}
	if _, err := checkOwnDir(mount); err != nil {
		return err
	}
	return os.Chmod(mount, closedMode)
}

// checkMounted checks that a volume of the expected type is mounted at the
// mount point by this user.
func checkMounted(mount string) error {
	mi, err := Statfs(mount)
	if err != nil {
		return err
	}
	if !mi.Mounted {
		return fmt.Errorf("%s: not mounted", mount)
	}
	if !mountTypes[mi.FSType] {
		return fmt.Errorf("%s: file system %q, apfs or hfs required", mount, mi.FSType)
	}
	if int(mi.Owner) != os.Getuid() {
		return fmt.Errorf("%s: mounted by uid %d", mount, mi.Owner)
	}
	return nil
}
