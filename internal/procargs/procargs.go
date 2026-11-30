// Package procargs reads the arguments of another process of the same
// user. keyer askpass uses it to name the SSH host of its parent ssh.
package procargs

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// ErrNotImplemented means this OS has no reader.
var ErrNotImplemented = errors.New("process arguments: not implemented on this OS")

// parseProcArgs2 parses the macOS kern.procargs2 buffer: argc as a 32-bit
// integer, the executable path, NUL padding, then argc NUL-terminated
// arguments and the environment.
func parseProcArgs2(b []byte) ([]string, error) {
	if len(b) < 4 {
		return nil, errors.New("process arguments: short buffer")
	}
	argc := int(binary.LittleEndian.Uint32(b[:4]))
	b = b[4:]
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return nil, errors.New("process arguments: no executable path")
	}
	b = b[i:]
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	args := make([]string, 0, argc)
	for len(args) < argc {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return nil, errors.New("process arguments: truncated")
		}
		args = append(args, string(b[:i]))
		b = b[i+1:]
	}
	return args, nil
}

// parseCmdline parses Linux /proc/<pid>/cmdline.
func parseCmdline(b []byte) []string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil
	}
	var out []string
	for _, p := range bytes.Split(b, []byte{0}) {
		out = append(out, string(p))
	}
	return out
}
