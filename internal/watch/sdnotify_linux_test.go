package watch

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestSDNotify(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if n, err := SDNotifyFromEnv(); n != nil || err != nil {
		t.Fatalf("without NOTIFY_SOCKET: %v %v", n, err)
	}
	t.Setenv("NOTIFY_SOCKET", "rel/path")
	if _, err := SDNotifyFromEnv(); err == nil {
		t.Fatal("relative path accepted")
	}
	for _, name := range []string{filepath.Join(t.TempDir(), "notify"), "@keyer-test-notify-" + time.Now().Format("150405.000000")} {
		addr := name
		if addr[0] == '@' {
			addr = "\x00" + addr[1:]
		}
		ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: addr, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("NOTIFY_SOCKET", name)
		n, err := SDNotifyFromEnv()
		if err != nil || n == nil {
			t.Fatal(err)
		}
		if err := n.Ready(); err != nil {
			t.Fatal(err)
		}
		if err := n.Ping(); err != nil {
			t.Fatal(err)
		}
		_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		for _, want := range []string{"READY=1", "WATCHDOG=1"} {
			k, _, err := ln.ReadFromUnix(buf)
			if err != nil || string(buf[:k]) != want {
				t.Fatalf("%s: %q %v", name, buf[:k], err)
			}
		}
		ln.Close()
		// The service is gone: an error, not a hang.
		if err := n.Ping(); err == nil {
			t.Fatal("heartbeat to a closed socket returned no error")
		}
	}
}
