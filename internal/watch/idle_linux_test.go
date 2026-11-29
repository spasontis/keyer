//go:build linux

package watch

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestMutterIdleLive queries the session Mutter when one is reachable: a
// CI runner has no GNOME session and skips.
func TestMutterIdleLive(t *testing.T) {
	const gdbus = "/usr/bin/gdbus"
	if _, err := os.Stat(gdbus); err != nil || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		t.Skip("no gdbus or no session bus")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d, err := MutterIdle{Path: gdbus}.Idle(ctx)
	if err != nil {
		t.Skipf("no Mutter IdleMonitor: %v", err)
	}
	if d < 0 {
		t.Fatal(d)
	}
}
