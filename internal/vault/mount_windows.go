package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// VolumeInfo describes a volume mounted at a directory.
type VolumeInfo struct {
	Label  string
	FSName string
	Serial uint32
}

// VolumeRoot reports whether dir is a volume root (a volume mount folder or a
// drive letter), via GetVolumeInformation. For a regular directory Windows
// returns an error (ERROR_DIR_NOT_ROOT and similar), reported as false with no error.
func VolumeRoot(dir string) (bool, VolumeInfo, error) {
	root := dir
	if !strings.HasSuffix(root, `\`) {
		root += `\`
	}
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return false, VolumeInfo{}, err
	}
	label := make([]uint16, windows.MAX_PATH+1)
	fs := make([]uint16, windows.MAX_PATH+1)
	var serial, maxComp, flags uint32
	if err := windows.GetVolumeInformation(p, &label[0], uint32(len(label)), &serial, &maxComp, &flags, &fs[0], uint32(len(fs))); err != nil {
		return false, VolumeInfo{}, nil
	}
	return true, VolumeInfo{Label: windows.UTF16ToString(label), FSName: windows.UTF16ToString(fs), Serial: serial}, nil
}

func isReparse(path string) (bool, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	a, err := windows.GetFileAttributes(p)
	if err != nil {
		return false, err
	}
	return a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

// PointState returns the mount point state:
//
//   - no directory or a regular directory: LOCKED;
//   - the directory is a volume root: OPEN (the core checks the .keyer-id label);
//   - the directory is a reparse point but not a volume root: if
//     its content is unreadable, it is a leftover of a previous mount: LOCKED;
//     if readable, the mount point leads to another directory: FAILED.
func PointState(mnt string) (State, error) {
	fi, err := os.Lstat(mnt)
	if errors.Is(err, os.ErrNotExist) {
		return StateClosed, nil
	}
	if err != nil {
		return StateFail, err
	}
	root, info, err := VolumeRoot(mnt)
	if err != nil {
		return StateFail, err
	}
	if root {
		if info.Serial == 0 && info.FSName == "" {
			return StateFail, fmt.Errorf("volume at %s has no information", mnt)
		}
		return StateOpen, nil
	}
	rep, err := isReparse(mnt)
	if err != nil {
		return StateFail, err
	}
	if !rep {
		if !fi.IsDir() {
			return StateFail, fmt.Errorf("%s is not a directory", mnt)
		}
		return StateClosed, nil
	}
	if _, err := os.ReadDir(mnt); err != nil {
		return StateClosed, nil
	}
	return StateFail, fmt.Errorf("%s leads to a directory that is not a vault volume", mnt)
}

// emptyPlainDir checks for an empty regular directory: Dokany mounts there.
func emptyPlainDir(dir string) error {
	rep, err := isReparse(dir)
	if err != nil {
		return err
	}
	if rep {
		return fmt.Errorf("%s is a leftover of a previous mount: remove the directory and create an empty one", dir)
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Readdirnames(1); err == nil {
		return fmt.Errorf("%s is not empty: files appeared in the closed mount point", dir)
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
