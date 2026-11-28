package watch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/spasontis/keyer/internal/config"
)

// Uevent delivers device events from the netlink NETLINK_KOBJECT_UEVENT
// socket, kernel group 1. The kernel allows receiving without root. Only
// kernel messages (nl_pid=0) count; process messages, including udev
// (group 2, "libudev" header), are skipped. A socket error, a receive
// overflow (ENOBUFS, events lost) and an unparsed kernel message return an
// error, which means FAILED and closing everything.
type Uevent struct {
	// Wait is the ctx cancel check interval (250 ms).
	Wait time.Duration
	// RcvBuf is the requested receive buffer size (1 MiB; the kernel caps
	// it at net.core.rmem_max).
	RcvBuf int
}

// UeventMsg is a parsed kernel message.
type UeventMsg struct {
	Action    string
	DevPath   string
	Subsystem string
	DevType   string
	Product   string // vid/pid/bcd without leading zeros
}

// ParseUevent parses a kernel message: "ACTION@DEVPATH\0KEY=VALUE\0...".
func ParseUevent(b []byte) (UeventMsg, error) {
	parts := bytes.Split(bytes.TrimRight(b, "\x00"), []byte{0})
	if len(parts) == 0 {
		return UeventMsg{}, errors.New("uevent: empty")
	}
	head := string(parts[0])
	at := strings.IndexByte(head, '@')
	if at <= 0 {
		return UeventMsg{}, fmt.Errorf("uevent: header %q", trim(head))
	}
	m := UeventMsg{Action: head[:at], DevPath: head[at+1:]}
	for _, p := range parts[1:] {
		k, v, ok := bytes.Cut(p, []byte{'='})
		if !ok {
			continue
		}
		switch string(k) {
		case "ACTION":
			if string(v) != m.Action {
				return UeventMsg{}, errors.New("uevent: ACTION does not match the header")
			}
		case "SUBSYSTEM":
			m.Subsystem = string(v)
		case "DEVTYPE":
			m.DevType = string(v)
		case "PRODUCT":
			m.Product = string(v)
		}
	}
	return m, nil
}

func trim(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}

// ParseProduct parses PRODUCT="1050/406/543" (hexadecimal numbers without
// leading zeros).
func ParseProduct(s string) (config.USBID, error) {
	f := strings.Split(s, "/")
	if len(f) != 3 {
		return config.USBID{}, fmt.Errorf("PRODUCT %q: expected vid/pid/bcd", trim(s))
	}
	v, err1 := strconv.ParseUint(f[0], 16, 16)
	p, err2 := strconv.ParseUint(f[1], 16, 16)
	if err1 != nil || err2 != nil {
		return config.USBID{}, fmt.Errorf("PRODUCT %q: not hexadecimal", trim(s))
	}
	return config.USBID{VID: uint16(v), PID: uint16(p)}, nil
}

// Event returns the watcher event; ok=false means the message is not about a device
// USB.
func (m UeventMsg) Event() (Event, bool, error) {
	if m.Subsystem != "usb" || m.Product == "" {
		return Event{}, false, nil
	}
	id, err := ParseProduct(m.Product)
	if err != nil {
		return Event{}, false, err
	}
	return Event{Removed: m.Action == "remove", ID: id}, true, nil
}

// Dispatch handles one socket message: from the kernel (pid 0) about a device
// in ids yields an event; a process message or another device is skipped;
// an unparsed kernel message is an error.
func Dispatch(b []byte, fromPid uint32, ids []config.USBID) (Event, bool, error) {
	if fromPid != 0 {
		return Event{}, false, nil
	}
	msg, err := ParseUevent(b)
	if err != nil {
		return Event{}, false, err
	}
	ev, ok, err := msg.Event()
	if err != nil || !ok {
		return Event{}, false, err
	}
	for _, x := range ids {
		if x == ev.ID {
			return ev, true, nil
		}
	}
	return Event{}, false, nil
}

// Run listens on the socket until ctx is canceled and sends events for devices in ids.
func (u Uevent) Run(ctx context.Context, ids []config.USBID, out chan<- Event) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	defer unix.Close(fd)
	rcv := u.RcvBuf
	if rcv == 0 {
		rcv = 1 << 20
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, rcv)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}); err != nil {
		return fmt.Errorf("netlink bind: %w", err)
	}
	return u.loop(ctx, fd, ids, out)
}

func (u Uevent) loop(ctx context.Context, fd int, ids []config.USBID, out chan<- Event) error {
	wait := u.Wait
	if wait == 0 {
		wait = 250 * time.Millisecond
	}
	buf := make([]byte, 16<<10)
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, err := unix.Poll(pfd, int(wait/time.Millisecond))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("netlink poll: %w", err)
		}
		if n == 0 {
			continue
		}
		if pfd[0].Revents&unix.POLLNVAL != 0 {
			return errors.New("netlink: invalid socket descriptor")
		}
		// On POLLERR, recv returns the socket error (ENOBUFS and others).
		for {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				break
			}
			if errors.Is(err, unix.ENOBUFS) {
				return errors.New("netlink: receive buffer overflow, events lost")
			}
			if err != nil {
				return fmt.Errorf("netlink recv: %w", err)
			}
			if n == len(buf) {
				return errors.New("netlink: message longer than buffer")
			}
			sa, ok := from.(*unix.SockaddrNetlink)
			if !ok {
				continue
			}
			ev, ok, err := Dispatch(buf[:n], sa.Pid, ids)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			select {
			case out <- ev:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

var _ Notifier = Uevent{}
