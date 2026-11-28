package watch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/spasontis/keyer/internal/config"
)

// SysfsDevices is the USB device directory in sysfs.
const SysfsDevices = "/sys/bus/usb/devices"

// Sysfs polls /sys/bus/usb/devices/*/idVendor and idProduct. An unreadable
// directory is an error (FAILED). A device that disappears during the walk
// is skipped.
type Sysfs struct {
	// Root is the device directory; empty means SysfsDevices.
	Root string
}

func (s Sysfs) root() string {
	if s.Root == "" {
		return SysfsDevices
	}
	return s.Root
}

// gone reports that the file disappeared with the device or the entry has
// none (a USB interface, not a device).
func gone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENODEV)
}

func readHex16(path string) (uint16, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(b))
	if len(s) != 4 {
		return 0, fmt.Errorf("%s: %q is not four characters", filepath.Base(path), s)
	}
	v, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not hexadecimal", filepath.Base(path), s)
	}
	return uint16(v), nil
}

// Present reports whether a device with a listed VID:PID is inserted.
func (s Sysfs) Present(ctx context.Context, ids []config.USBID) (bool, error) {
	if len(ids) == 0 {
		return false, errors.New("USB ID list is empty")
	}
	ents, err := os.ReadDir(s.root())
	if err != nil {
		return false, err
	}
	for _, e := range ents {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		dir := filepath.Join(s.root(), e.Name())
		vid, err := readHex16(filepath.Join(dir, "idVendor"))
		if err != nil {
			if gone(err) {
				continue
			}
			return false, err
		}
		pid, err := readHex16(filepath.Join(dir, "idProduct"))
		if err != nil {
			if gone(err) {
				continue
			}
			return false, err
		}
		for _, id := range ids {
			if id.VID == vid && id.PID == pid {
				return true, nil
			}
		}
	}
	return false, nil
}

var _ Presence = Sysfs{}
