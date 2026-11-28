package vault_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/vault/vaulttest"
)

func TestCheckID(t *testing.T) {
	d := t.TempDir()
	id := []byte("0123456789abcdef")
	if err := vault.CheckID(d, id); !errors.Is(err, vault.ErrIDMismatch) {
		t.Fatalf("no label: %v", err)
	}
	if err := vault.WriteID(d, id); err != nil {
		t.Fatal(err)
	}
	if err := vault.CheckID(d, id); err != nil {
		t.Fatal(err)
	}
	if err := vault.CheckID(d, []byte("fedcba9876543210")); !errors.Is(err, vault.ErrIDMismatch) {
		t.Fatalf("other vault: %v", err)
	}
	// A link instead of a file is rejected.
	d2 := t.TempDir()
	if err := os.Symlink(filepath.Join(d, vault.IDFile), filepath.Join(d2, vault.IDFile)); err == nil {
		if err := vault.CheckID(d2, id); !errors.Is(err, vault.ErrIDMismatch) {
			t.Fatalf("link accepted: %v", err)
		}
	}
}

func TestFakeHidesContentWhenClosed(t *testing.T) {
	spec := vault.Spec{Place: "a", Root: filepath.Join(t.TempDir(), "a")}
	f := vaulttest.New(t, spec)
	ctx := context.Background()
	if err := f.Create(ctx, []byte("pw")); err != nil {
		t.Fatal(err)
	}
	if err := f.Open(ctx, []byte("other")); err == nil {
		t.Fatal("wrong password opened the vault")
	}
	if err := f.Open(ctx, []byte("pw")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(f.MountPoint(), "x"), []byte("1"), 0o600)
	if err := f.Close(ctx, false); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(f.MountPoint()); len(ents) != 0 {
		t.Fatal("closed mount point is not empty")
	}
	f.Open(ctx, []byte("pw"))
	if _, err := os.Stat(filepath.Join(f.MountPoint(), "x")); err != nil {
		t.Fatal("content lost")
	}
}

func TestFakeRefusesOutsideTemp(t *testing.T) {
	if err := vaulttest.InTemp("/home/example/vault"); !errors.Is(err, vaulttest.ErrOutsideTemp) {
		t.Fatalf("path outside the temp directory: %v", err)
	}
	if err := vaulttest.InTemp(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestUnimplementedIsFail(t *testing.T) {
	u := vault.Unimplemented{Spec: vault.Spec{Place: "a", Root: "/x"}}
	st, err := u.State(context.Background())
	if st != vault.StateFail || !errors.Is(err, vault.ErrNotImplemented) {
		t.Fatalf("%v %v", st, err)
	}
}
