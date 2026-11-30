package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Layout holds the Keyer directories on this machine. Per-OS values come
// from paths_<os>.go via platform:
//
//	Linux:   Data $XDG_DATA_HOME/keyer, State $XDG_STATE_HOME/keyer,
//	         Config $XDG_CONFIG_HOME/keyer, Run $XDG_RUNTIME_DIR/keyer
//	macOS:   Data and Config ~/Library/Application Support/keyer,
//	         State ~/Library/Logs/keyer, Run …/Application Support/keyer/.run
//	Windows: Data, State and Config %LOCALAPPDATA%\keyer, Run %LOCALAPPDATA%\keyer\.run
//
// On macOS and Windows Run is inside the places directory: a name starting
// with a dot cannot be a place, so the socket directory never collides with a place.
type Layout struct {
	Data   string // place roots
	State  string // journal
	Config string // keys.json, machine.json
	Run    string // watcher socket, directory 0700
}

// Validate checks that all paths are absolute and clean.
func (l Layout) Validate() error {
	for name, p := range map[string]string{"data": l.Data, "state": l.State, "config": l.Config, "run": l.Run} {
		if err := absPath(p); err != nil {
			return fmt.Errorf("directory %s: %w", name, err)
		}
	}
	return nil
}

// Journal returns the journal path.
func (l Layout) Journal() string { return filepath.Join(l.State, "journal.log") }

// UVRetries is the highest fingerprint attempts count seen per key model,
// for keyer askpass.
func (l Layout) UVRetries() string { return filepath.Join(l.State, "uv-retries.json") }

// Socket returns the watcher socket path.
func (l Layout) Socket() string { return filepath.Join(l.Run, "watch.sock") }

// Keys returns the key list path.
func (l Layout) Keys() string { return filepath.Join(l.Config, "keys.json") }

// Machine returns the machine settings path.
func (l Layout) Machine() string { return filepath.Join(l.Config, "machine.json") }

// reserved holds the close command words that cannot be a place.
var reserved = map[string]bool{"all": true}

// ValidPlace validates a place name: same as ValidName, except the reserved word "all".
func ValidPlace(p string) error {
	if err := ValidName(p); err != nil {
		return fmt.Errorf("place: %w", err)
	}
	if reserved[strings.ToLower(p)] {
		return fmt.Errorf("place %q is a reserved command word", p)
	}
	return nil
}

// IsAll reports whether s is the word "all" of the close command.
func IsAll(s string) bool { return reserved[strings.ToLower(s)] }

// PlaceRoot returns the place directory.
func (l Layout) PlaceRoot(place string) (string, error) {
	if err := ValidPlace(place); err != nil {
		return "", err
	}
	return filepath.Join(l.Data, place), nil
}

// Places returns the places that have keyer.json, sorted.
func (l Layout) Places() ([]string, error) {
	ents, err := os.ReadDir(l.Data)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() || ValidPlace(e.Name()) != nil {
			continue
		}
		if fi, err := os.Lstat(filepath.Join(l.Data, e.Name(), "keyer.json")); err == nil && fi.Mode().IsRegular() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// EnsureDirs creates the directories with mode 0700.
func (l Layout) EnsureDirs() error {
	for _, d := range []string{l.Data, l.State, l.Config, l.Run} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func credTag(id []byte) string {
	h := sha256.Sum256(id)
	return hex.EncodeToString(h[:4])
}
