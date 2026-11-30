package procargs

import (
	"os"
	"strconv"
)

// Of returns the arguments of process pid.
func Of(pid int) ([]string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return nil, err
	}
	return parseCmdline(b), nil
}
