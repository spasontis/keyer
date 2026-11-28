package fido

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/windows"

	"github.com/spasontis/keyer/internal/config"
)

// Default returns the Windows backend: webauthn.dll. The libfido2 tools are
// not used here: the Yubico build of fido2-assert.exe sets the raw salt flag
// and is needed only to compare the output manually. ids is the device list
// for Devices; empty means config.DefaultUSBIDs.
func Default(ids []config.USBID) (Authenticator, error) {
	return NewWebAuthn(deviceList(ids)...)
}

// Devices lists HID devices from the device list via cfgmgr32, without
// opening the device and without requesting a touch. webauthn.dll selects
// the key itself, so Path here is the interface path for check.
func (w *WebAuthn) Devices(ctx context.Context) ([]Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g, err := windows.GUIDFromString("{4D1E55B2-F16F-11CF-88CB-001111000030}")
	if err != nil {
		return nil, err
	}
	paths, err := windows.CM_Get_Device_Interface_List("", &g, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
	if errors.Is(err, windows.ERROR_NO_SUCH_DEVICE_INTERFACE) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("HID device list: %w", err)
	}
	return FilterHIDDevices(paths, w.IDs), nil
}
