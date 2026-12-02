package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/toolcheck"
)

// Audit checks memory locking, swap encryption (sysctl vm.swapusage), the
// password after display sleep (sysadminctl -screenLock status), that the
// libfido2 tools and GnuPG are owned by root (toolcheck), and that this
// program is owned by root and signed with the hardened runtime.
func (Darwin) Audit(ctx context.Context) []Finding {
	var out []Finding
	lim := memlockLimit()
	if err := secret.ProbeLock(secret.MaxLocked); err != nil {
		out = append(out, Finding{What: "memory locking", Err: fmt.Errorf("%w; RLIMIT_MEMLOCK %s", err, lim)})
	} else {
		out = append(out, Finding{What: "memory locking", OK: fmt.Sprintf("%d KiB locked, RLIMIT_MEMLOCK %s", secret.MaxLocked>>10, lim)})
	}
	if enc, err := swapEncrypted(); err != nil {
		out = append(out, Finding{What: "swap", Err: err})
	} else if !enc {
		out = append(out, Finding{What: "swap", Err: errors.New("vm.swapusage: swap not encrypted")})
	} else {
		out = append(out, Finding{What: "swap", OK: "encrypted"})
	}
	if err := (closer.PMSetLocker{}).Check(ctx); err != nil {
		out = append(out, Finding{What: "password after display sleep", Err: fmt.Errorf("%w; set \"Require password: immediately\"", err)})
	} else {
		out = append(out, Finding{What: "password after display sleep", OK: "required immediately"})
	}
	if dir, err := fido.FindToolDir(fido.DarwinToolDirs); err != nil {
		out = append(out, Finding{What: "libfido2 tools", Err: err})
	} else {
		out = append(out, Finding{What: "libfido2 tools", OK: dir + ", owned by root with their libraries"})
	}
	if dir, err := ToolDir(DarwinGPGDirs, gpgNames...); err != nil {
		out = append(out, Finding{What: "GnuPG", Warn: fmt.Sprintf("keyer gpg open unavailable: %v", err)})
	} else {
		out = append(out, Finding{What: "GnuPG", OK: dir + ", owned by root with its libraries"})
	}
	out = append(out, selfFinding())
	out = append(out, Finding{What: "key removal", Warn: "no IOKit events: removal is detected by a 1 s poll counting listed devices; replacing a key with another listed device faster than the poll is not detected"})
	return out
}

func memlockLimit() string {
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &r); err != nil {
		return "unknown: " + err.Error()
	}
	if r.Cur == unix.RLIM_INFINITY {
		return "unlimited"
	}
	return fmt.Sprintf("%d KiB", r.Cur>>10)
}

// swapEncrypted reads the xsu_encrypted field of struct xsw_usage: three
// uint64, a uint32 page size, boolean_t (int32). amd64 and arm64 are
// little-endian.
func swapEncrypted() (bool, error) {
	b, err := unix.SysctlRaw("vm.swapusage")
	if err != nil {
		return false, fmt.Errorf("vm.swapusage: %w", err)
	}
	if len(b) < 32 {
		return false, fmt.Errorf("vm.swapusage: %d bytes, expected 32", len(b))
	}
	return binary.LittleEndian.Uint32(b[28:32]) != 0, nil
}

var _ Auditor = Darwin{}

// selfFinding checks the running Keyer program. It handles M and every
// secret derived from it: a copy the user's processes can overwrite, or one
// that loads DYLD_INSERT_LIBRARIES, gives them all. A replaced program
// would not report itself, so this check guards an installed program
// against a later mistake, not against a replacement.
func selfFinding() Finding {
	const what = "keyer program"
	exe, err := os.Executable()
	if err != nil {
		return Finding{What: what, Err: err}
	}
	if err := toolcheck.Trusted(exe); err != nil {
		return Finding{What: what, Err: fmt.Errorf("%w; install it owned by root (sudo install -o root -g wheel -m 0555)", err)}
	}
	ok, err := toolcheck.HardenedRuntime(exe)
	if err != nil {
		return Finding{What: what, Err: err}
	}
	if !ok {
		return Finding{What: what, Err: fmt.Errorf("%s: not signed with the hardened runtime (codesign -f -s - -o runtime)", exe)}
	}
	return Finding{What: what, OK: exe + ", owned by root, hardened runtime"}
}
