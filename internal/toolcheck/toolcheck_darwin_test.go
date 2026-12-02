//go:build darwin

package toolcheck

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestTrustedSystemTool(t *testing.T) {
	// A system program: root-owned, its libraries in the shared cache.
	if err := Trusted("/usr/bin/ssh"); err != nil {
		t.Fatalf("/usr/bin/ssh: %v", err)
	}
	if err := Trusted("usr/bin/ssh"); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestTrustedRefusesUserOwned(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tool")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Trusted(p); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("user-owned program: %v", err)
	}
	// A link from a root-owned name does not help: the target is checked.
	l := filepath.Join(dir, "link")
	if err := os.Symlink(p, l); err != nil {
		t.Fatal(err)
	}
	if err := Trusted(l); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("link to a user-owned program: %v", err)
	}
}

func TestCheckChainAndMode(t *testing.T) {
	owners := map[uint32]bool{0: true, uint32(os.Getuid()): true}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "tool")
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	// The test binary is a Mach-O file that loads only system libraries.
	if err := check(p, owners); err != nil {
		t.Fatalf("owned chain: %v", err)
	}
	if err := os.Chmod(p, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := check(p, owners); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("group-writable program: %v", err)
	}
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := check(p, owners); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("writable directory: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := check(p, owners); err == nil {
		t.Fatal("non-executable file accepted")
	}
	// Not a Mach-O file.
	s := filepath.Join(dir, "script")
	if err := os.WriteFile(s, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := check(s, owners); err == nil {
		t.Fatal("script accepted")
	}
}

func TestLibsToCheck(t *testing.T) {
	got, err := libsToCheck([]string{
		"/usr/lib/libSystem.B.dylib",
		"/System/Library/Frameworks/Security.framework/Versions/A/Security",
		"/opt/local/lib/libfido2.1.dylib",
	})
	if err != nil || len(got) != 1 || got[0] != "/opt/local/lib/libfido2.1.dylib" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"@rpath/libfido2.dylib", "@loader_path/x.dylib", "lib/x.dylib"} {
		if _, err := libsToCheck([]string{bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestDylibLoadsHomebrew(t *testing.T) {
	// On a machine with Homebrew libfido2: the tool is user-owned and loads
	// user-owned libraries, both refused.
	const p = "/opt/homebrew/bin/fido2-assert"
	if _, err := os.Stat(p); err != nil {
		t.Skip("no Homebrew libfido2")
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	libs, err := imports(real)
	if err != nil {
		t.Fatal(err)
	}
	if len(libs) == 0 {
		t.Fatal("no non-system libraries found")
	}
	if err := Trusted(p); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Homebrew tool: %v", err)
	}
}
