//go:build darwin

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// maxSunPath is the socket path limit in sockaddr_un on macOS (sun_path, 104
// bytes including the terminating NUL).
const maxSunPath = 104

// DefaultLayout returns the Keyer directories on macOS for the user in $HOME.
// The launchd agent and the terminal get the same $HOME, so the watcher
// socket does not depend on variables such as TMPDIR and XDG_RUNTIME_DIR.
func DefaultLayout() (Layout, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Layout{}, fmt.Errorf("home directory: %w", err)
	}
	return DarwinLayout(home)
}

// DarwinLayout returns the layout under the home directory:
//
//	Data   ~/Library/Application Support/keyer (place roots)
//	Config ~/Library/Application Support/keyer (keys.json is a file next to the places)
//	Run    ~/Library/Application Support/keyer/.run (a name starting with a dot cannot be a place)
//	State  ~/Library/Logs/keyer (journal)
func DarwinLayout(home string) (Layout, error) {
	if err := absPath(home); err != nil {
		return Layout{}, fmt.Errorf("home directory: %w", err)
	}
	if home == "/" {
		return Layout{}, errors.New("home directory is the file system root")
	}
	data := filepath.Join(home, "Library", "Application Support", "keyer")
	l := Layout{
		Data:   data,
		State:  filepath.Join(home, "Library", "Logs", "keyer"),
		Config: data,
		Run:    filepath.Join(data, ".run"),
	}
	if err := l.Validate(); err != nil {
		return Layout{}, err
	}
	if n := len(l.Socket()); n >= maxSunPath {
		return Layout{}, fmt.Errorf("watcher socket path is %d bytes, macOS limit %d: %s", n, maxSunPath-1, l.Socket())
	}
	return l, nil
}
