package watch

import (
	"context"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/spasontis/keyer/internal/config"
)

func uevent(head string, kv ...string) []byte {
	return []byte(head + "\x00" + strings.Join(kv, "\x00") + "\x00")
}

func TestDispatch(t *testing.T) {
	ids := config.DefaultUSBIDs
	rm := uevent("remove@/devices/pci0000:00/0000:00:14.0/usb1/1-3",
		"ACTION=remove", "DEVPATH=/devices/pci0000:00/0000:00:14.0/usb1/1-3", "SUBSYSTEM=usb",
		"DEVTYPE=usb_device", "PRODUCT=1050/406/543", "TYPE=0/0/0", "SEQNUM=4242")
	ev, ok, err := Dispatch(rm, 0, ids)
	if err != nil || !ok || !ev.Removed || ev.ID != (config.USBID{VID: 0x1050, PID: 0x0406}) {
		t.Fatalf("%+v %v %v", ev, ok, err)
	}
	// A USB interface also carries PRODUCT.
	iface := uevent("remove@/devices/x/1-3/1-3:1.0", "ACTION=remove", "SUBSYSTEM=usb", "DEVTYPE=usb_interface", "PRODUCT=1050/402/100")
	if ev, ok, err := Dispatch(iface, 0, ids); err != nil || !ok || !ev.Removed {
		t.Fatalf("interface: %+v %v %v", ev, ok, err)
	}
	add := uevent("add@/devices/x/1-3", "ACTION=add", "SUBSYSTEM=usb", "PRODUCT=1050/406/543")
	if ev, ok, err := Dispatch(add, 0, ids); err != nil || !ok || ev.Removed {
		t.Fatalf("add: %+v %v %v", ev, ok, err)
	}
	// A process message (udev, fake sender) is skipped.
	if _, ok, err := Dispatch(rm, 1234, ids); ok || err != nil {
		t.Fatal("non-kernel message accepted")
	}
	// Another device and non-USB are skipped.
	other := uevent("remove@/devices/x/1-4", "ACTION=remove", "SUBSYSTEM=usb", "PRODUCT=46d/c52b/1211")
	if _, ok, err := Dispatch(other, 0, ids); ok || err != nil {
		t.Fatal("foreign device accepted")
	}
	hid := uevent("remove@/devices/x/hidraw/hidraw3", "ACTION=remove", "SUBSYSTEM=hidraw")
	if _, ok, err := Dispatch(hid, 0, ids); ok || err != nil {
		t.Fatal("hidraw accepted")
	}
	// An unparsed kernel message is an error (FAILED).
	for _, bad := range [][]byte{
		[]byte("no header\x00ACTION=remove\x00"),
		uevent("remove@/x", "ACTION=add"),
		uevent("remove@/x", "ACTION=remove", "SUBSYSTEM=usb", "PRODUCT=1050"),
		uevent("remove@/x", "ACTION=remove", "SUBSYSTEM=usb", "PRODUCT=zz/406/1"),
	} {
		if _, _, err := Dispatch(bad, 0, ids); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// Real netlink socket: subscribing without root works, canceling ctx
// ends Run without error.
func TestUeventRunCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- (Uevent{Wait: 20 * time.Millisecond}).Run(ctx, config.DefaultUSBIDs, make(chan Event, 1))
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not finish after cancel")
	}
}

// A process message to the watcher socket port yields no event.
func TestUeventIgnoresUserSender(t *testing.T) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		t.Skip("netlink unavailable:", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		t.Fatal(err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	port := sa.(*unix.SockaddrNetlink).Pid

	snd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(snd)
	msg := uevent("remove@/devices/x/1-3", "ACTION=remove", "SUBSYSTEM=usb", "PRODUCT=1050/406/543")
	if err := unix.Sendto(snd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Pid: port}); err != nil {
		// The kernel rejects sends from an unprivileged process: an event
		// cannot be forged at all.
		if err == unix.EPERM {
			return
		}
		t.Fatal(err)
	}
	out := make(chan Event, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := (Uevent{Wait: 20 * time.Millisecond}).loop(ctx, fd, config.DefaultUSBIDs, out); err != nil {
		t.Fatalf("loop: %v", err)
	}
	select {
	case ev := <-out:
		t.Fatalf("process event accepted: %+v", ev)
	default:
	}
}
