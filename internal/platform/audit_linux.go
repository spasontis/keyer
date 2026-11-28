package platform

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/spasontis/keyer/internal/secret"
)

// Kernel paths for environment checks; replaced in tests.
var (
	procSwaps    = "/proc/swaps"
	sysRoot      = "/sys"
	sysPowerDisk = "/sys/power/disk"
	sysPowerSt   = "/sys/power/state"
)

// Swap is a swap device from /proc/swaps.
type Swap struct {
	Name, Type string
	// Encrypted means swap on dm-crypt or in RAM (zram).
	Encrypted bool
	// Err means encryption could not be determined.
	Err error
}

// Audit checks memory locking, swap and hibernation.
func (linuxPlatform) Audit(context.Context) []Finding {
	var out []Finding
	lim := MemlockLimit()
	if err := secret.ProbeLock(secret.MaxLocked); err != nil {
		out = append(out, Finding{What: "memory locking", Err: fmt.Errorf("%w; RLIMIT_MEMLOCK %s", err, lim)})
	} else {
		out = append(out, Finding{What: "memory locking", OK: fmt.Sprintf("%d KiB locked, RLIMIT_MEMLOCK %s", secret.MaxLocked>>10, lim)})
	}
	swaps, err := Swaps()
	if err != nil {
		out = append(out, Finding{What: "swap", Err: err})
		return out
	}
	open := false
	for _, s := range swaps {
		switch {
		case s.Err != nil:
			open = true
			out = append(out, Finding{What: "swap " + s.Name, Err: fmt.Errorf("encryption not confirmed: %w", s.Err)})
		case !s.Encrypted:
			open = true
			out = append(out, Finding{What: "swap " + s.Name, Err: errors.New("device not encrypted: unlocked process memory, including vault file contents held by clients, is written to disk in the clear")})
		default:
			out = append(out, Finding{What: "swap " + s.Name, OK: "encrypted or in RAM"})
		}
	}
	if len(swaps) == 0 {
		out = append(out, Finding{What: "swap", OK: "none"})
	}
	hib, mode := Hibernation()
	switch {
	case !hib:
		out = append(out, Finding{What: "hibernation", OK: "unavailable (" + mode + ")"})
	case len(swaps) == 0:
		out = append(out, Finding{What: "hibernation", OK: "no swap, nowhere to write the memory image"})
	case open:
		out = append(out, Finding{What: "hibernation", Err: fmt.Errorf("available (%s): an image of all memory, including locked memory, is written to unencrypted swap", mode)})
	default:
		out = append(out, Finding{What: "hibernation", OK: "available, swap encrypted"})
	}
	return out
}

// Swaps returns the swap devices and their encryption.
func Swaps() ([]Swap, error) {
	b, err := os.ReadFile(procSwaps)
	if err != nil {
		return nil, fmt.Errorf("swap: %w", err)
	}
	var out []Swap
	sc := bufio.NewScanner(bytes.NewReader(b))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		// The kernel writes a space in a file name as \040.
		s := Swap{Name: strings.ReplaceAll(f[0], `\040`, " "), Type: f[1]}
		s.Encrypted, s.Err = swapEncrypted(s)
		out = append(out, s)
	}
	return out, sc.Err()
}

func swapEncrypted(s Swap) (bool, error) {
	var st unix.Stat_t
	if err := unix.Stat(s.Name, &st); err != nil {
		return false, err
	}
	var dev uint64
	switch s.Type {
	case "partition":
		dev = st.Rdev
	case "file":
		dev = st.Dev
	default:
		return false, fmt.Errorf("type %q not recognized", s.Type)
	}
	maj, min := unix.Major(dev), unix.Minor(dev)
	if maj == 0 {
		// Anonymous device (btrfs and similar): the block device chain is
		// not visible in sysfs.
		return false, errors.New("file system without a block device in sysfs")
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "dev", "block", fmt.Sprintf("%d:%d", maj, min)))
	if err != nil {
		return false, err
	}
	return cryptBacked(dir, 0)
}

// cryptBacked reports whether the sysfs device dir is backed by dm-crypt:
// it has a CRYPT- uuid itself, all its lower devices (slaves) are backed by
// dm-crypt, or it is a partition of such a device. zram is swap in RAM.
func cryptBacked(dir string, depth int) (bool, error) {
	if depth > 16 {
		return false, errors.New("device chain too deep")
	}
	name := filepath.Base(dir)
	if strings.HasPrefix(name, "zram") {
		return true, nil
	}
	if u, err := os.ReadFile(filepath.Join(dir, "dm", "uuid")); err == nil && bytes.HasPrefix(u, []byte("CRYPT-")) {
		return true, nil
	}
	if ents, err := os.ReadDir(filepath.Join(dir, "slaves")); err == nil && len(ents) > 0 {
		for _, e := range ents {
			sub, err := filepath.EvalSymlinks(filepath.Join(dir, "slaves", e.Name()))
			if err != nil {
				return false, err
			}
			ok, err := cryptBacked(sub, depth+1)
			if err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	}
	if _, err := os.Stat(filepath.Join(dir, "partition")); err == nil {
		return cryptBacked(filepath.Dir(dir), depth+1)
	}
	return false, nil
}

// Hibernation reports whether the kernel can write a memory image to disk:
// /sys/power/state contains disk and the /sys/power/disk mode is not
// [disabled].
func Hibernation() (bool, string) {
	st, err := os.ReadFile(sysPowerSt)
	if err != nil || !bytes.Contains(st, []byte("disk")) {
		return false, "no disk mode"
	}
	d, err := os.ReadFile(sysPowerDisk)
	if err != nil {
		return false, "mode not readable"
	}
	mode := strings.TrimSpace(string(d))
	if i := strings.IndexByte(mode, '['); i >= 0 {
		if j := strings.IndexByte(mode[i:], ']'); j > 0 {
			mode = mode[i+1 : i+j]
		}
	}
	return mode != "disabled", mode
}

var _ Auditor = linuxPlatform{}
