package fido

import (
	"fmt"

	"github.com/spasontis/keyer/internal/config"
)

// libfido2 tools (package fido2-tools or libfido2-tools).
const (
	AssertProgram = "fido2-assert"
	CredProgram   = "fido2-cred"
	TokenProgram  = "fido2-token"
)

// Default returns the libfido2 tools backend on Linux. find returns the
// absolute tool path from system directories; PATH is not searched.
// /dev/hidrawN is accessible to the user via the udev uaccess rule
// (systemd 60-fido-id.rules), root is not required. ids is the device list;
// empty means config.DefaultUSBIDs.
func Default(find func(name string) (string, error), ids []config.USBID) (Authenticator, error) {
	paths := make([]string, 0, 3)
	for _, n := range []string{AssertProgram, CredProgram, TokenProgram} {
		p, err := find(n)
		if err != nil {
			return nil, fmt.Errorf("%s: %w (package fido2-tools)", n, err)
		}
		paths = append(paths, p)
	}
	c, err := NewCLI(paths[0], paths[1], paths[2], deviceList(ids)...)
	if err != nil {
		return nil, err
	}
	c.Env = []string{"LC_ALL=C"}
	return c, nil
}
