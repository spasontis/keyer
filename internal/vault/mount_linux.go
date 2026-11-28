package vault

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// MountInfoPath is the mount table of the process mount namespace.
const MountInfoPath = "/proc/self/mountinfo"

// Mount is one /proc/self/mountinfo line.
type Mount struct {
	ID     string
	Point  string // mount point
	FSType string // fuse.gocryptfs, ext4 …
	Source string // for gocryptfs, the ciphertext directory
}

// ErrMountInfo means the mount table was not parsed.
var ErrMountInfo = errors.New("mount table not parsed")

// maxMountInfo is the table size limit: anything larger is a parse error.
const maxMountInfo = 16 << 20

// ParseMountInfo parses the proc(5) format, section /proc/pid/mountinfo.
// Line: id, parent, device, root, mount point, options, optional
// fields, "-", type, source, superblock options.
func ParseMountInfo(r io.Reader) ([]Mount, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxMountInfo+1))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var out []Mount
	total := 0
	for sc.Scan() {
		line := sc.Text()
		total += len(line) + 1
		if total > maxMountInfo {
			return nil, fmt.Errorf("%w: more than %d bytes", ErrMountInfo, maxMountInfo)
		}
		if line == "" {
			continue
		}
		f := strings.Split(line, " ")
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if len(f) < 10 || sep < 0 || sep+2 >= len(f) {
			return nil, fmt.Errorf("%w: line %q", ErrMountInfo, trimLine(line))
		}
		point, err := unescapeMount(f[4])
		if err != nil {
			return nil, err
		}
		fstype, err := unescapeMount(f[sep+1])
		if err != nil {
			return nil, err
		}
		src, err := unescapeMount(f[sep+2])
		if err != nil {
			return nil, err
		}
		out = append(out, Mount{ID: f[0], Point: point, FSType: fstype, Source: src})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMountInfo, err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty", ErrMountInfo)
	}
	return out, nil
}

func trimLine(s string) string {
	if len(s) > 120 {
		return s[:120]
	}
	return s
}

// unescapeMount decodes the octal \ooo codes the kernel uses for
// space, tab, newline and backslash.
func unescapeMount(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+3 >= len(s) {
			return "", fmt.Errorf("%w: code %q", ErrMountInfo, s)
		}
		v := 0
		for _, c := range s[i+1 : i+4] {
			if c < '0' || c > '7' {
				return "", fmt.Errorf("%w: code %q", ErrMountInfo, s)
			}
			v = v*8 + int(c-'0')
		}
		if v > 255 {
			return "", fmt.Errorf("%w: code %q", ErrMountInfo, s)
		}
		b.WriteByte(byte(v))
		i += 3
	}
	return b.String(), nil
}

// TopMount returns the top mount at point (the last line with this
// mount point: a later mount covers an earlier one).
func TopMount(ms []Mount, point string) (Mount, bool) {
	for i := len(ms) - 1; i >= 0; i-- {
		if ms[i].Point == point {
			return ms[i], true
		}
	}
	return Mount{}, false
}

// ReadMounts reads the mount table; an empty path means MountInfoPath.
func ReadMounts(path string) ([]Mount, error) {
	if path == "" {
		path = MountInfoPath
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseMountInfo(f)
}
