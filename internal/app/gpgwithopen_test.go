package app

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/spasontis/keyer/internal/vault"
)

// gpgWithOpenEnv: the place has a recipients file with the key-derived
// public key and is closed again; returns the derived fingerprint.
func gpgWithOpenEnv(t *testing.T, gen int) (*env, *fakeGPG, string, string) {
	e, g, phrase := gpgEnv(t)
	fpr := e.public(GPGOptions{Generation: gen})
	mnt := e.fake("sessions").MountPoint()
	e.must(os.WriteFile(vault.GPGRecipientsPath(mnt), e.out.Bytes(), 0o600))
	e.must(e.a.Close(ctxT(t), "sessions"))
	return e, g, fpr, phrase
}

func (e *env) journalText() string {
	e.t.Helper()
	data, err := os.ReadFile(e.p.layout.Journal())
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

// gpg_with_open: one touch opens the place and puts the OpenPGP key of the
// configured generation into the agent of the place, the same key gpg open
// derives; the journal marks the request and the load.
func TestOpenLoadsGPGWithOneTouch(t *testing.T) {
	e, g, fpr, _ := gpgWithOpenEnv(t, 2)
	e.writeMachine(`{"format":1,"gpg_with_open":{"sessions":2}}`)
	calls := e.keyCalls()
	e.must(e.a.Open(ctxT(t), "sessions", OpenOptions{}))
	if n := e.keyCalls() - calls; n != 1 {
		t.Fatalf("key requests %d, want 1", n)
	}
	if len(g.secrets) != 1 || g.secrets[0] != fpr {
		t.Fatalf("secret keys %v, want %s", g.secrets, fpr)
	}
	home := vault.GPGHome(e.fake("sessions").MountPoint())
	if fi, err := os.Stat(home); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("GnuPG home: %v", err)
	}
	j := e.journalText()
	if !strings.Contains(j, `"event":"open-request","place":"sessions","slot":"resident"`) ||
		!strings.Contains(j, `"detail":"with-openpgp"`) ||
		!strings.Contains(j, `"event":"gpg-open","place":"sessions"`) {
		t.Fatalf("journal:\n%s", j)
	}

	e.p.pres.set(false)
	eventually(t, "close on removal", func() bool { return e.state("sessions") == vault.StateClosed })
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GnuPG home left: %v", err)
	}
}

// Without the place in gpg_with_open, and for an open by the phrase, the
// open sends one salt and loads no key.
func TestOpenWithoutGPGWithOpen(t *testing.T) {
	e, g, _, phrase := gpgWithOpenEnv(t, 1)
	e.writeMachine(`{"format":1,"gpg_with_open":{"other":1}}`)
	e.must(e.a.Open(ctxT(t), "sessions", OpenOptions{}))
	if len(g.secrets) != 0 || len(g.calls) != 0 {
		t.Fatalf("gpg called: %v", g.calls)
	}
	if strings.Contains(e.journalText(), "with-openpgp") {
		t.Fatal("second salt sent for a place not in gpg_with_open")
	}
	e.must(e.a.Close(ctxT(t), "sessions"))

	e.writeMachine(`{"format":1,"gpg_with_open":{"sessions":1}}`)
	e.a.In = strings.NewReader(phrase + "\n")
	e.must(e.a.Open(ctxT(t), "sessions", OpenOptions{Phrase: true}))
	if len(g.secrets) != 0 {
		t.Fatal("phrase open loaded the key")
	}
}

// A key that the recipients file does not list (another generation): the
// place opens, no agent is left, the journal has the error and the
// message names gpg open.
func TestOpenGPGWithOpenFailureKeepsPlace(t *testing.T) {
	e, g, _, _ := gpgWithOpenEnv(t, 1)
	e.writeMachine(`{"format":1,"gpg_with_open":{"sessions":3}}`)
	errb := &strings.Builder{}
	e.a.Err = errb
	e.must(e.a.Open(ctxT(t), "sessions", OpenOptions{}))
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("place not open")
	}
	if len(g.secrets) != 0 {
		t.Fatal("secret key imported")
	}
	if _, err := os.Lstat(vault.GPGHome(e.fake("sessions").MountPoint())); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("GnuPG home left after a failed load")
	}
	if !strings.Contains(errb.String(), "keyer gpg open sessions") {
		t.Fatalf("message:\n%s", errb.String())
	}
	if !strings.Contains(e.journalText(), `"event":"gpg-open","place":"sessions","pid":`) || !strings.Contains(e.journalText(), `"result":"error","detail":"failed"`) {
		t.Fatalf("journal:\n%s", e.journalText())
	}
}

// An invalid machine.json does not block the open: one salt, a WARNING.
func TestOpenBadMachineJSON(t *testing.T) {
	e, g, _, _ := gpgWithOpenEnv(t, 1)
	e.writeMachine(`{"format":1,"gpg_with_open":{"sessions":0}}`)
	errb := &strings.Builder{}
	e.a.Err = errb
	e.must(e.a.Open(ctxT(t), "sessions", OpenOptions{}))
	if len(g.secrets) != 0 || !strings.Contains(errb.String(), "WARNING") {
		t.Fatalf("bad machine.json: secrets %v\n%s", g.secrets, errb.String())
	}
}
