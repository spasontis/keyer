package closer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		c, j := newCloser(tr, newProcs(tr))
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
		// The journal lies outside the vault: the gpg step names the
		// failure in fixed words, without the GnuPG home path.
		var seen bool
		for _, e := range j.Entries {
			if e.Step != StepGPG {
				continue
			}
			seen = true
			if strings.Contains(e.Detail, home) || strings.Contains(e.Detail, v.MountPoint()) || !strings.Contains(e.Detail, "gpgconf") {
				t.Fatalf("%s: journal detail %q", name, e.Detail)
			}
		}
		if !seen {
			t.Fatalf("%s: no gpg step in the journal", name)
		}
	}
}

func TestStopGPGRelative(t *testing.T) {
	if err := StopGPG(context.Background(), &fakeRunner{tr: &trace{}}, fk("gpgconf"), "gpg"); err == nil {
		t.Fatal("relative home accepted")
	}
}

// hangRunner ignores the context and never returns: a gpgconf stuck on a
// hung mount, as a system call the context does not interrupt.
type hangRunner struct{ release chan struct{} }

func (h hangRunner) Run(context.Context, []string) error {
	<-h.release
	return nil
}

// A GnuPG step that hangs is bounded by the step timeout: the error is
// recorded and the sequence goes on to close the vault.
func TestCloseGPGHangBounded(t *testing.T) {
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	c.Tools.GPGConf = fk("gpgconf")
	h := hangRunner{release: make(chan struct{})}
	defer close(h.release)
	c.Runner = h
	c.StepTimeout = 50 * time.Millisecond
	v := openFake(t, tr, "keys")
	if err := os.MkdirAll(vault.GPGHome(v.MountPoint()), 0o700); err != nil {
		t.Fatal(err)
	}
	done := make(chan *Report, 1)
	go func() { done <- c.Close(context.Background(), Plan{Groups: []Group{{Vaults: []vault.Vault{v}}}}) }()
	select {
	case rep := <-done:
		if err := rep.Err(); err == nil || !strings.Contains(err.Error(), "gpg keys") {
			t.Fatalf("hang not recorded: %v", err)
		}
		if tr.index("vault keys force=false") < 0 {
			t.Fatalf("vault not closed after the hung step:\n%s", tr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("close blocked on the GnuPG step")
	}
}

// A GnuPG home outside the vaults: stopped and removed after the groups and
// before the SSH step; a missing home gets no step.
func TestCloseSessionGPGHome(t *testing.T) {
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	c.Tools.GPGConf = fk("gpgconf")
	c.Tools.SSHAdd = fk("ssh-add")
	v := openFake(t, tr, "plain")
	home := filepath.Join(t.TempDir(), "gpg")
	if err := os.MkdirAll(filepath.Join(home, "private-keys-v1.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "gpg")
	rep := c.Close(context.Background(), Plan{Groups: []Group{{Vaults: []vault.Vault{v}}}, GPGHomes: []string{home, missing}, AgentClear: true})
	if err := rep.Err(); err != nil {
		t.Fatal(err)
	}
	kill := tr.index("run " + fk("gpgconf") + " --homedir " + home + " --kill all")
	unmount := tr.index("vault plain force=false")
	ssh := tr.index("run " + fk("ssh-add") + " -D")
	if kill < 0 || unmount < 0 || ssh < 0 || kill < unmount || kill > ssh {
		t.Fatalf("order: unmount %d, gpgconf %d, ssh-add %d:\n%s", unmount, kill, ssh, tr)
	}
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GnuPG home left: %v", err)
	}
	n := 0
	for _, s := range rep.Steps {
		if s.Step == StepGPG {
			n++
			if s.Name != SessionGPG {
				t.Fatalf("gpg step for %s", s.Name)
			}
		}
	}
	if n != 1 || strings.Count(tr.String(), "gpgconf") != 1 {
		t.Fatalf("gpg steps %d:\n%s", n, tr)
	}
}
