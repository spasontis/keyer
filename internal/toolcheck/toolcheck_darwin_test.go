//go:build darwin

package toolcheck

import (
	"errors"
	"os"
	"os/exec"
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

func TestHardenedRuntime(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	sign := func(args ...string) {
		t.Helper()
		out, err := exec.Command("/usr/bin/codesign", append([]string{"-f", "-s", "-"}, append(args, p)...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("codesign: %v %s", err, out)
		}
	}
	// The Go linker signs ad hoc without the runtime flag.
	sign()
	if ok, err := HardenedRuntime(p); err != nil || ok {
		t.Fatalf("ad hoc: %v %v", ok, err)
	}
	sign("-o", "runtime")
	if ok, err := HardenedRuntime(p); err != nil || !ok {
		t.Fatalf("runtime: %v %v", ok, err)
	}
	s := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(s, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := HardenedRuntime(s); err == nil {
		t.Fatal("script accepted")
	}
}

func TestCodeDirRuntimeRejects(t *testing.T) {
	for _, sig := range [][]byte{nil, make([]byte, 12), {0xfa, 0xde, 0x0c, 0xc0, 0, 0, 0, 12, 0xff, 0, 0, 0}} {
		if _, err := codeDirRuntime(sig); err == nil {
			t.Errorf("%x accepted", sig)
		}
	}
}

func TestTrustedRefusesLinkInUserDir(t *testing.T) {
	// The attack: a link in a directory the user can write points at a
	// root-owned system program, passes a check of its target, and is
	// pointed at another program after the check. The link and its
	// directory must pass too.
	if err := Trusted("/usr/bin/true"); err != nil {
		t.Fatalf("/usr/bin/true: %v", err)
	}
	l := filepath.Join(t.TempDir(), "fido2-assert")
	if err := os.Symlink("/usr/bin/true", l); err != nil {
		t.Fatal(err)
	}
	if err := Trusted(l); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("link in a user directory to a root-owned program: %v", err)
	}
	// Relative link hops resolve against the directory of the link.
	owners := map[uint32]bool{0: true, uint32(os.Getuid()): true}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../../../../../../../../../usr/bin/true", filepath.Join(dir, "rel")); err != nil {
		t.Fatal(err)
	}
	real, err := resolveOwned(filepath.Join(dir, "rel"), owners)
	if err != nil || real != "/usr/bin/true" {
		t.Fatalf("relative link: %q %v", real, err)
	}
}
