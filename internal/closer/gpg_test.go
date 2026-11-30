package closer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spasontis/keyer/internal/vault"
)

// A vault with a GnuPG home: the agent is stopped and the home removed
// before the unmount; a vault without one gets no gpg step.
func TestCloseGPGBeforeUnmount(t *testing.T) {
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	c.Tools.GPGConf = fk("gpgconf")
	withKey := openFake(t, tr, "keys")
	plain := openFake(t, tr, "plain")
	home := vault.GPGHome(withKey.MountPoint())
	if err := os.MkdirAll(filepath.Join(home, "private-keys-v1.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "private-keys-v1.d", "x.key"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := c.Close(context.Background(), Plan{Groups: []Group{{Vaults: []vault.Vault{withKey, plain}}}})
	if err := rep.Err(); err != nil {
		t.Fatal(err)
	}
	kill := tr.index("run " + fk("gpgconf") + " --homedir " + home + " --kill all")
	unmount := tr.index("vault keys force=false")
	if kill < 0 || unmount < 0 || kill > unmount {
		t.Fatalf("gpgconf not before the unmount:\n%s", tr)
	}
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GnuPG home left: %v", err)
	}
	n := 0
	for _, s := range rep.Steps {
		if s.Step == StepGPG {
			n++
			if s.Name != "keys" {
				t.Fatalf("gpg step for %s", s.Name)
			}
		}
	}
	if n != 1 || strings.Count(tr.String(), "gpgconf") != 1 {
		t.Fatalf("gpg steps %d:\n%s", n, tr)
	}
}

// gpgconf fails or is missing: the step is an error, the home is still
// removed and the vault still closes.
func TestCloseGPGFailure(t *testing.T) {
	for name, conf := range map[string]string{"gpgconf fails": fk("gpgconf"), "no gpgconf": ""} {
		tr := &trace{}
		c, _ := newCloser(tr, newProcs(tr))
		c.Tools.GPGConf = conf
		c.Runner = &fakeRunner{tr: tr, fail: map[string]bool{"gpgconf": true}}
		v := openFake(t, tr, "keys")
		home := vault.GPGHome(v.MountPoint())
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		rep := c.Close(context.Background(), Plan{Groups: []Group{{Vaults: []vault.Vault{v}}}})
		if err := rep.Err(); err == nil || !strings.Contains(err.Error(), "gpg keys") {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: GnuPG home left", name)
		}
		if len(rep.Failed) != 0 {
			t.Fatalf("%s: vault not closed", name)
		}
	}
}

func TestStopGPGRelative(t *testing.T) {
	if err := StopGPG(context.Background(), &fakeRunner{tr: &trace{}}, fk("gpgconf"), "gpg"); err == nil {
		t.Fatal("relative home accepted")
	}
}
