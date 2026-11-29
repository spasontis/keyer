//go:build windows

package watch

import (
	"context"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	idleUser32           = windows.NewLazySystemDLL("user32.dll")
	idleKernel32         = windows.NewLazySystemDLL("kernel32.dll")
	procGetLastInputInfo = idleUser32.NewProc("GetLastInputInfo")
	procGetTickCount     = idleKernel32.NewProc("GetTickCount")
)

// lastInputInfo is LASTINPUTINFO.
type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

// LastInputIdle is the Windows idle source: GetLastInputInfo of the
// session the watcher runs in (the scheduled task runs in the user session).
type LastInputIdle struct{}

// Idle returns the time since the last input event of the session.
func (LastInputIdle) Idle(context.Context) (time.Duration, error) {
	if err := procGetLastInputInfo.Find(); err != nil {
		return 0, err
	}
	if err := procGetTickCount.Find(); err != nil {
		return 0, err
	}
	li := lastInputInfo{cbSize: uint32(unsafe.Sizeof(lastInputInfo{}))}
	r, _, err := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&li)))
	if r == 0 {
		return 0, fmt.Errorf("GetLastInputInfo: %w", err)
	}
	now, _, _ := procGetTickCount.Call()
	return IdleFromTicks(uint32(now), li.dwTime), nil
}
