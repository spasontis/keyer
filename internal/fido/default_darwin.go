//go:build darwin

package fido

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/toolcheck"
)

// DarwinToolDirs lists the libfido2 tool directories on macOS in search order:
// MacPorts, then Homebrew on Apple Silicon and on Intel (refused while owned by
// the user, listed so the error names them). PATH is not used: the tool path
// is absolute and does not depend on the environment.
var DarwinToolDirs = []string{"/opt/local/bin", "/opt/homebrew/bin", "/usr/local/bin"}

// Default returns the libfido2 tools backend (sudo port install libfido2). All
// three tools come from the same directory. ids is the device list; empty
// means config.DefaultUSBIDs.
func Default(ids []config.USBID) (Authenticator, error) {
	dir, err := FindToolDir(DarwinToolDirs)
	if err != nil {
		return nil, err
	}
	return NewCLI(
		filepath.Join(dir, "fido2-assert"),
		filepath.Join(dir, "fido2-cred"),
		filepath.Join(dir, "fido2-token"),
		deviceList(ids)...,
	)
}

// toolNames lists the libfido2 tools Keyer needs.
var toolNames = []string{"fido2-assert", "fido2-cred", "fido2-token"}

// FindToolDir returns the first directory that holds all three libfido2 tools,
// each passing toolcheck.Trusted: the tools see the hmac-secret output, so
// they, their libraries and the directories above them must be owned by
// root. A Homebrew prefix is owned by the user and is refused.
func FindToolDir(dirs []string) (string, error) {
	return findToolDir(dirs, toolcheck.Trusted)
}

func findToolDir(dirs []string, trusted func(string) error) (string, error) {
	var errs []error
	for _, dir := range dirs {
		if err := checkToolDir(dir, trusted); err != nil {
			errs = append(errs, err)
			continue
		}
		return dir, nil
	}
	return "", fmt.Errorf("%w: libfido2 tools owned by root not found (sudo port install libfido2): %v",
		ErrNotImplemented, errors.Join(errs...))
}

func checkToolDir(dir string, trusted func(string) error) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s: path is not absolute", dir)
	}
	for _, n := range toolNames {
		if err := trusted(filepath.Join(dir, n)); err != nil {
			return err
		}
	}
	return nil
}
