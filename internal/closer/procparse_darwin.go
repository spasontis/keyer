//go:build darwin

package closer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// ParseProcArgs2 — the program path from the sysctl kern.procargs2 response:
// int32 argc in host byte order (little-endian on amd64 and arm64), then
// the path passed to execve, NUL-terminated.
func ParseProcArgs2(b []byte) (string, error) {
	if len(b) < 5 {
		return "", errors.New("kern.procargs2: short response")
	}
	if argc := int32(binary.LittleEndian.Uint32(b[:4])); argc < 0 {
		return "", fmt.Errorf("kern.procargs2: argc %d", argc)
	}
	rest := b[4:]
	i := bytes.IndexByte(rest, 0)
	if i <= 0 {
		return "", errors.New("kern.procargs2: program path not found")
	}
	return string(rest[:i]), nil
}

// ParsePIDs — process ids, one per line (lsof -t output).
func ParsePIDs(out []byte) ([]int, error) {
	var pids []int
	seen := map[int]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		pid, err := strconv.Atoi(line)
		if err != nil || pid <= 0 {
			return nil, fmt.Errorf("lsof: line %q is not a process id", line)
		}
		if !seen[pid] {
			seen[pid] = true
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// exeMatcher compares a program path with the paths from settings: exact
// match of the cleaned path or a match after resolving links.
type exeMatcher struct {
	want map[string]string // path as in settings or resolved -> path from settings
}

func newExeMatcher(exes []string, resolve func(string) (string, error)) exeMatcher {
	m := exeMatcher{want: map[string]string{}}
	for _, e := range exes {
		if !filepath.IsAbs(e) {
			continue
		}
		c := filepath.Clean(e)
		m.want[c] = c
		if r, err := resolve(c); err == nil && filepath.IsAbs(r) {
			m.want[r] = c
		}
	}
	return m
}

// match — the settings path matching the process program, or "".
func (m exeMatcher) match(exe string, resolve func(string) (string, error)) string {
	if !filepath.IsAbs(exe) {
		return ""
	}
	c := filepath.Clean(exe)
	if w, ok := m.want[c]; ok {
		return w
	}
	if r, err := resolve(c); err == nil {
		if w, ok := m.want[r]; ok {
			return w
		}
	}
	return ""
}

// LsofHoldersArgs — lsof arguments for holders of dir: a mount point means
// the whole file system (+f), otherwise a directory walk (+D). -w suppresses
// warnings, -t prints only process ids.
func LsofHoldersArgs(dir string, mountRoot bool) []string {
	if mountRoot {
		return []string{"-w", "-t", "+f", "--", dir}
	}
	return []string{"-w", "-t", "+D", dir}
}
