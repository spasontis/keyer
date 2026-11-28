//go:build darwin

package fido

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func makeTools(t *testing.T, dir string, mode os.FileMode, names ...string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 1\n"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFindToolDir(t *testing.T) {
	root := t.TempDir()
	partial := filepath.Join(root, "partial")
	open := filepath.Join(root, "open")
	good := filepath.Join(root, "good")
	makeTools(t, partial, 0o755, "fido2-assert", "fido2-token")
	makeTools(t, open, 0o777, toolNames...)
	makeTools(t, good, 0o755, toolNames...)

	dir, err := FindToolDir([]string{filepath.Join(root, "missing"), partial, open, good})
	if err != nil {
		t.Fatal(err)
	}
	if dir != good {
		t.Fatalf("selected %s", dir)
	}
	if _, err := FindToolDir([]string{partial, open, "relative/bin"}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("incomplete set: %v", err)
	}
}

func TestDarwinToolDirsAbsolute(t *testing.T) {
	for _, d := range DarwinToolDirs {
		if !filepath.IsAbs(d) {
			t.Fatal(d)
		}
	}
}
