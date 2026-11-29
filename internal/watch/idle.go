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
	"time"
)

// IdleSource returns the user input idle time of the session: GNOME Mutter
// IdleMonitor on Linux, IOHIDSystem HIDIdleTime on macOS, GetLastInputInfo
// on Windows.
type IdleSource interface {
	Idle(ctx context.Context) (time.Duration, error)
}

// ErrIdle reports idle time output that was not parsed.
var ErrIdle = errors.New("idle time output not parsed")

// maxIdleOutput bounds the output of an idle time tool.
const maxIdleOutput = 64 << 10

// MutterIdleArgs asks GNOME Mutter for the user input idle time in
// milliseconds over the session bus.
var MutterIdleArgs = []string{"call", "--session",
	"--dest", "org.gnome.Mutter.IdleMonitor",
	"--object-path", "/org/gnome/Mutter/IdleMonitor/Core",
	"--method", "org.gnome.Mutter.IdleMonitor.GetIdletime"}

// MutterIdle is the Linux idle source: gdbus and the GNOME Mutter
// IdleMonitor (GNOME on Wayland and X11). Other desktops have no such
// service: the call fails and idle_close is off. logind IdleSinceHint is
// not used: it changes when the session sets IdleHint after the desktop
// idle delay, not on every input.
type MutterIdle struct {
	// Path is the absolute gdbus path.
	Path string
}

// Idle runs gdbus and parses the reply.
func (m MutterIdle) Idle(ctx context.Context) (time.Duration, error) {
	out, err := runIdleTool(ctx, m.Path, MutterIdleArgs, nil)
	if err != nil {
		return 0, err
	}
	return ParseMutterIdle(out)
}

var mutterReply = regexp.MustCompile(`^\(uint64 ([0-9]+),\)$`)

// ParseMutterIdle parses the gdbus reply "(uint64 12345,)": milliseconds.
func ParseMutterIdle(out []byte) (time.Duration, error) {
	m := mutterReply.FindSubmatch(bytes.TrimSpace(out))
	if m == nil {
		return 0, fmt.Errorf("%w: gdbus reply %q", ErrIdle, clip(out))
	}
	ms, err := strconv.ParseUint(string(m[1]), 10, 63)
	if err != nil || ms > uint64(maxIdle/time.Millisecond) {
		return 0, fmt.Errorf("%w: gdbus reply %q", ErrIdle, clip(out))
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// IORegIdleArgs lists the IOHIDSystem object with its properties.
var IORegIdleArgs = []string{"-r", "-d", "1", "-c", "IOHIDSystem"}

// IORegIdle is the macOS idle source: HIDIdleTime of IOHIDSystem from
// ioreg, in nanoseconds.
type IORegIdle struct {
	// Path is the absolute ioreg path.
	Path string
}

// Idle runs ioreg and parses HIDIdleTime.
func (i IORegIdle) Idle(ctx context.Context) (time.Duration, error) {
	out, err := runIdleTool(ctx, i.Path, IORegIdleArgs, []string{"LC_ALL=C"})
	if err != nil {
		return 0, err
	}
	return ParseIORegIdle(out)
}

var iorIdle = regexp.MustCompile(`"HIDIdleTime" = ([0-9]+)\s*$`)

// ParseIORegIdle parses HIDIdleTime lines of ioreg output: decimal
// nanoseconds. Several objects give the smallest value: input on any of
// them is activity.
func ParseIORegIdle(out []byte) (time.Duration, error) {
	found := false
	var best uint64
	for _, line := range bytes.Split(out, []byte("\n")) {
		m := iorIdle.FindSubmatch(bytes.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		ns, err := strconv.ParseUint(string(m[1]), 10, 63)
		if err != nil || ns > uint64(maxIdle) {
			return 0, fmt.Errorf("%w: HIDIdleTime %s", ErrIdle, m[1])
		}
		if !found || ns < best {
			best, found = ns, true
		}
	}
	if !found {
		return 0, fmt.Errorf("%w: no HIDIdleTime", ErrIdle)
	}
	return time.Duration(best), nil
}

// IdleFromTicks returns the idle time from GetTickCount and
// LASTINPUTINFO.dwTime, both milliseconds since boot in 32 bits. The
// unsigned difference is correct across the 49.7-day wrap.
func IdleFromTicks(now, last uint32) time.Duration {
	return time.Duration(now-last) * time.Millisecond
}

// maxIdle bounds a parsed idle time: longer means a parse error.
const maxIdle = 10 * 365 * 24 * time.Hour

func clip(b []byte) []byte {
	b = bytes.TrimSpace(b)
	if len(b) > 80 {
		return b[:80]
	}
	return b
}

// runIdleTool runs a tool by absolute path without a shell. env nil means
// the inherited environment: gdbus needs DBUS_SESSION_BUS_ADDRESS.
func runIdleTool(ctx context.Context, path string, args, env []string) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, fmt.Errorf("idle tool path is not absolute: %q", path)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	if env != nil {
		cmd.Env = env
	}
	var out idleBuf
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if out.over {
		return nil, fmt.Errorf("%w: output exceeds %d bytes", ErrIdle, maxIdleOutput)
	}
	return out.b, nil
}

type idleBuf struct {
	b    []byte
	over bool
}

func (c *idleBuf) Write(p []byte) (int, error) {
	if room := maxIdleOutput - len(c.b); room < len(p) {
		c.over = true
		c.b = append(c.b, p[:max(room, 0)]...)
		return len(p), nil
	}
	c.b = append(c.b, p...)
	return len(p), nil
}
