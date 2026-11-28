package fido

import (
	"errors"
	"os"
	"testing"

	"github.com/spasontis/keyer/internal/config"
)

func TestDefaultLinux(t *testing.T) {
	find := func(n string) (string, error) { return "/usr/bin/" + n, nil }
	a, err := Default(find, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := a.(*CLI)
	if !ok {
		t.Fatalf("backend %T", a)
	}
	if c.AssertPath != "/usr/bin/fido2-assert" || c.CredPath != "/usr/bin/fido2-cred" || c.TokenPath != "/usr/bin/fido2-token" {
		t.Fatalf("paths %+v", c)
	}
	if len(c.IDs) != len(config.DefaultUSBIDs) {
		t.Fatalf("device list %v", c.IDs)
	}
	for i, id := range config.DefaultUSBIDs {
		if c.IDs[i] != id {
			t.Fatalf("device list %v", c.IDs)
		}
	}
	custom := []config.USBID{{VID: 0x20a0, PID: 0x42b1}}
	a, err = Default(find, custom)
	if err != nil {
		t.Fatal(err)
	}
	if c := a.(*CLI); len(c.IDs) != 1 || c.IDs[0] != custom[0] {
		t.Fatalf("custom device list %v", c.IDs)
	}
	custom[0].PID = 1
	if c := a.(*CLI); c.IDs[0].PID != 0x42b1 {
		t.Fatal("device list shared with the caller")
	}
	if len(c.Env) != 1 || c.Env[0] != "LC_ALL=C" {
		t.Fatalf("environment %v", c.Env)
	}
}

func TestDefaultLinuxMissing(t *testing.T) {
	find := func(n string) (string, error) {
		if n == AssertProgram {
			return "", os.ErrNotExist
		}
		return "/usr/bin/" + n, nil
	}
	if _, err := Default(find, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error %v", err)
	}
	rel := func(n string) (string, error) { return n, nil }
	if _, err := Default(rel, nil); err == nil {
		t.Fatal("relative path accepted")
	}
}
