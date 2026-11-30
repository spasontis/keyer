package procargs

import "golang.org/x/sys/unix"

// Of returns the arguments of process pid.
func Of(pid int) ([]string, error) {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil, err
	}
	return parseProcArgs2(b)
}
