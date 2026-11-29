//go:build windows

package watch

import (
	"context"
	"testing"
)

// TestLastInputIdleLive calls GetLastInputInfo in the test session.
func TestLastInputIdleLive(t *testing.T) {
	d, err := LastInputIdle{}.Idle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d < 0 {
		t.Fatal(d)
	}
}
