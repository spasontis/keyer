package secret

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// LinuxHardener disables core dumps and ptrace by processes of the same
// user: prctl(PR_SET_DUMPABLE, 0) and RLIMIT_CORE=0. With dumpable=0 the
// process /proc/<pid> files are owned by root, and /proc/<pid>/mem and
// environ are closed to other processes of the user.
//
// PR_SET_NO_NEW_PRIVS is not set: closing a vault runs the setuid
// fusermount3, and unmounting does not work without privilege elevation.
type LinuxHardener struct{}

// Harden enables the protection and verifies it by reading it back.
func (LinuxHardener) Harden() error {
	var errs []error
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		errs = append(errs, fmt.Errorf("RLIMIT_CORE=0: %w", err))
	} else {
		var r unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &r); err != nil || r.Cur != 0 || r.Max != 0 {
			errs = append(errs, errors.New("RLIMIT_CORE is not 0 after setting"))
		}
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		errs = append(errs, fmt.Errorf("PR_SET_DUMPABLE=0: %w", err))
	} else if v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || v != 0 {
		errs = append(errs, errors.New("dumpable is not 0 after setting"))
	}
	return errors.Join(errs...)
}
