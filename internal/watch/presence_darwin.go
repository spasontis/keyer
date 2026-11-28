//go:build darwin

package watch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/spasontis/keyer/internal/config"
)

// IORegPath is the system ioreg.
const IORegPath = "/usr/sbin/ioreg"

// IORegArgs lists USB devices with properties, lines not truncated. IOKit
// notifications require cgo, so macOS has only polling in v0.
var IORegArgs = []string{"-r", "-c", "IOUSBHostDevice", "-l", "-w", "0"}

// maxIORegOutput is the ioreg output limit; more means FAILED.
const maxIORegOutput = 8 << 20

// ErrIOReg reports unparsed ioreg output.
var ErrIOReg = errors.New("ioreg output not parsed")

// IORegPresence polls ioreg for a device with a listed VID:PID.
type IORegPresence struct {
	// Path is the absolute ioreg path; empty means IORegPath.
	Path string
}

// Present reports whether at least one listed key is inserted.
func (p IORegPresence) Present(ctx context.Context, ids []config.USBID) (bool, error) {
	n, err := p.Count(ctx, ids)
	return n > 0, err
}

// Count returns the number of inserted listed devices. There are no IOKit
// events, so the watcher compares the count between polls: one of two keys
// removed means the count dropped and everything closes. A start or parse
// error is a poll error, and the watcher closes everything.
//
// WARNING: replacing a key with another listed key faster than the poll
// interval (1 s) does not change the count and goes unnoticed.
func (p IORegPresence) Count(ctx context.Context, ids []config.USBID) (int, error) {
	path := p.Path
	if path == "" {
		path = IORegPath
	}
	if !filepath.IsAbs(path) {
		return 0, fmt.Errorf("ioreg path is not absolute: %q", path)
	}
	cmd := exec.CommandContext(ctx, path, IORegArgs...)
	cmd.Env = []string{"LC_ALL=C"}
	out := &capBuffer{max: maxIORegOutput}
	cmd.Stdout = out
	cmd.Stderr = nil
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, fmt.Errorf("ioreg: %w", err)
	}
	if out.over {
		return 0, fmt.Errorf("%w: output exceeds %d bytes", ErrIOReg, maxIORegOutput)
	}
	devs, err := ParseIOReg(out.b.Bytes())
	if err != nil {
		return 0, err
	}
	return CountMatch(devs, ids), nil
}

type capBuffer struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.max - c.b.Len(); room < len(p) {
		c.over = true
		if room < 0 {
			room = 0
		}
		p = p[:room]
	}
	c.b.Write(p)
	return n, nil
}

var (
	iorObject = regexp.MustCompile(`^[\s|]*\+-o `)
	iorClass  = regexp.MustCompile(`<class ([A-Za-z0-9_]+)[,>]`)
	iorProp   = regexp.MustCompile(`^[\s|]*"(idVendor|idProduct)" = (0x[0-9a-fA-F]+|[0-9]+)\s*$`)
)

// ParseIOReg parses ioreg -l output: each object starts with a "+-o" line,
// idVendor and idProduct are decimal or 0x. Objects without both properties
// are skipped. Child objects of another class (IOUSBHostInterface interfaces
// repeat the device idVendor and idProduct) are skipped: one device, one
// entry, and the key count does not depend on the number of interfaces.
// Objects present but no idVendor at all means the format changed, which is
// an error. Empty output means no USB devices.
func ParseIOReg(out []byte) ([]config.USBID, error) {
	type obj struct {
		vid, pid       uint16
		hasVID, hasPID bool
	}
	var (
		objs    []obj
		cur     *obj
		sawVID  bool
		objects int
	)
	skip := false
	for _, line := range bytes.Split(out, []byte("\n")) {
		if iorObject.Match(line) {
			if c := iorClass.FindSubmatch(line); c != nil && string(c[1]) != "IOUSBHostDevice" {
				skip, cur = true, nil
				continue
			}
			skip = false
			objs = append(objs, obj{})
			cur = &objs[len(objs)-1]
			objects++
			continue
		}
		m := iorProp.FindSubmatch(line)
		if m == nil || skip {
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("%w: property before object", ErrIOReg)
		}
		v, err := strconv.ParseUint(string(m[2]), 0, 16)
		if err != nil {
			return nil, fmt.Errorf("%w: %s = %s", ErrIOReg, m[1], m[2])
		}
		if string(m[1]) == "idVendor" {
			cur.vid, cur.hasVID, sawVID = uint16(v), true, true
		} else {
			cur.pid, cur.hasPID = uint16(v), true
		}
	}
	if objects > 0 && !sawVID {
		return nil, fmt.Errorf("%w: %d objects without idVendor", ErrIOReg, objects)
	}
	var ids []config.USBID
	for _, o := range objs {
		if o.hasVID && o.hasPID {
			ids = append(ids, config.USBID{VID: o.vid, PID: o.pid})
		}
	}
	return ids, nil
}

// CountMatch returns how many detected devices are in the list.
func CountMatch(found, want []config.USBID) int {
	n := 0
	for _, f := range found {
		for _, w := range want {
			if f == w {
				n++
				break
			}
		}
	}
	return n
}

var _ Counter = IORegPresence{}

// AnyMatch reports whether at least one detected device is in the list.
func AnyMatch(found, want []config.USBID) bool {
	for _, f := range found {
		for _, w := range want {
			if f == w {
				return true
			}
		}
	}
	return false
}
