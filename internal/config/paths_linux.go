package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// LinuxLayout returns the Keyer directories per XDG Base Directory:
//
//	Data   $XDG_DATA_HOME/keyer,   default ~/.local/share/keyer
//	State  $XDG_STATE_HOME/keyer,  default ~/.local/state/keyer
//	Config $XDG_CONFIG_HOME/keyer, default ~/.config/keyer
//	Run    $XDG_RUNTIME_DIR/keyer; without XDG_RUNTIME_DIR, State/run
//
// A relative variable value is ignored and replaced by the default, as the
// XDG specification requires. getenv and home are injected by tests.
func LinuxLayout(getenv func(string) string, home string) (Layout, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if !filepath.IsAbs(home) {
		return Layout{}, fmt.Errorf("home directory is not absolute: %q", home)
	}
	home = filepath.Clean(home)
	xdg := func(name, def string) string {
		if v := getenv(name); v != "" && filepath.IsAbs(v) {
			return filepath.Clean(v)
		}
		return filepath.Join(home, def)
	}
	l := Layout{
		Data:   filepath.Join(xdg("XDG_DATA_HOME", ".local/share"), "keyer"),
		State:  filepath.Join(xdg("XDG_STATE_HOME", ".local/state"), "keyer"),
		Config: filepath.Join(xdg("XDG_CONFIG_HOME", ".config"), "keyer"),
	}
	if rt := getenv("XDG_RUNTIME_DIR"); rt != "" && filepath.IsAbs(rt) {
		l.Run = filepath.Join(filepath.Clean(rt), "keyer")
	} else {
		l.Run = filepath.Join(l.State, "run")
	}
	return l, l.Validate()
}

// DefaultLayout returns the directories from the process environment.
func DefaultLayout() (Layout, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Layout{}, err
	}
	if home == "" {
		return Layout{}, errors.New("home directory not set")
	}
	return LinuxLayout(os.Getenv, home)
}
