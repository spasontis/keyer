//go:build darwin

package watch

import (
	"context"
	"testing"
	"time"
)

// TestIORegIdleLive reads HIDIdleTime from the system ioreg.
func TestIORegIdleLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := IORegIdle{Path: IORegPath}.Idle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d < 0 {
		t.Fatal(d)
	}
}
