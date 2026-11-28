package closer

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// WorkstationLocker — LockWorkStation from the user session. The call is
// asynchronous: success means the system accepted the request. From
// session 0 (service) the screen cannot be locked, which is an error.
type WorkstationLocker struct{}

func (WorkstationLocker) Lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var sess uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sess); err != nil {
		return fmt.Errorf("process session: %w", err)
	}
	if sess == 0 {
		return errors.New("process in session 0: the user screen cannot be locked from here")
	}
	if err := procLockWorkStation.Find(); err != nil {
		return err
	}
	if r, _, e := procLockWorkStation.Call(); r == 0 {
		return fmt.Errorf("LockWorkStation: %w", e)
	}
	return nil
}
