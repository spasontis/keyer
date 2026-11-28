package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// maxUnixPath is the AF_UNIX socket path limit on Windows (sun_path, 108 bytes
// of UTF-8 including the terminating NUL, afunix.h).
const maxUnixPath = 108

// DefaultLayout returns the Keyer directories on Windows under the current
// user's LocalAppData folder. The path comes from SHGetKnownFolderPath, not
// from %LOCALAPPDATA%: the scheduled task and the terminal get the same value.
func DefaultLayout() (Layout, error) {
	local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return Layout{}, fmt.Errorf("LocalAppData folder: %w", err)
	}
	return WindowsLayout(local)
}

// WindowsLayout returns the layout under the LocalAppData folder:
//
//	Data   %LOCALAPPDATA%\keyer (place roots)
//	Config %LOCALAPPDATA%\keyer (keys.json)
//	State  %LOCALAPPDATA%\keyer (journal.log)
//	Run    %LOCALAPPDATA%\keyer\.run (socket; a name starting with a dot cannot be a place)
func WindowsLayout(localAppData string) (Layout, error) {
	if err := absPath(localAppData); err != nil {
		return Layout{}, fmt.Errorf("LocalAppData folder: %w", err)
	}
	if strings.HasPrefix(localAppData, `\\`) {
		return Layout{}, errors.New("LocalAppData folder is on a network path: socket and journal must be on a local disk")
	}
	if filepath.Dir(localAppData) == localAppData {
		return Layout{}, errors.New("LocalAppData folder is a drive root")
	}
	data := filepath.Join(localAppData, "keyer")
	l := Layout{Data: data, State: data, Config: data, Run: filepath.Join(data, ".run")}
	if err := l.Validate(); err != nil {
		return Layout{}, err
	}
	if n := len(l.Socket()); n >= maxUnixPath {
		return Layout{}, fmt.Errorf("socket path is %d bytes, AF_UNIX limit %d: %s", n, maxUnixPath-1, l.Socket())
	}
	return l, nil
}
