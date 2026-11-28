//go:build darwin

package fido

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spasontis/keyer/internal/config"
)

// DarwinToolDirs lists the libfido2 tool directories on macOS in search order:
// Homebrew on Apple Silicon, Homebrew on Intel, MacPorts. PATH is not
// used: the tool path is absolute and does not depend on the environment.
var DarwinToolDirs = []string{"/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"}

// Default returns the libfido2 tools backend (brew install libfido2). All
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

// FindToolDir returns the first directory that holds all three libfido2 tools.
// Each tool is a regular executable not writable by group or others; the
// directory is not writable by others either.
func FindToolDir(dirs []string) (string, error) {
	var errs []error
	for _, dir := range dirs {
		if err := checkToolDir(dir); err != nil {
			errs = append(errs, err)
			continue
		}
		return dir, nil
	}
	return "", fmt.Errorf("%w: libfido2 tools not found (brew install libfido2): %v",
		ErrNotImplemented, errors.Join(errs...))
}

func checkToolDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s: path is not absolute", dir)
	}
	di, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !di.IsDir() || di.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("%s: not a directory or writable by others", dir)
	}
	for _, n := range toolNames {
		p := filepath.Join(dir, n)
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			return fmt.Errorf("%s is not an executable file", p)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s: writable by group or others", p)
		}
	}
	return nil
}
