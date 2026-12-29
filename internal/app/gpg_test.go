package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/openpgpkey"
	"github.com/spasontis/keyer/internal/platform"
	"github.com/spasontis/keyer/internal/vault"
)

// fakeGPG plays gpg: --import reads binary secret keys or armored public
// keys from stdin, --list-secret-keys prints the imported secret keys; a
// key file is written to the home as gpg-agent would.
type fakeGPG struct {
	mu      sync.Mutex
	secrets []string
	publics []string
	calls   []string
}

func (g *fakeGPG) run(_ context.Context, argv []string, stdin []byte) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, strings.Join(argv, " "))
	if argv[1] != "--homedir" {
		return nil, errors.New("no --homedir")
	}
	home := argv[2]
	args := argv[3:]
	switch {
	case hasArg(args, "--import") && bytes.HasPrefix(stdin, []byte("-----BEGIN")):
		fprs, err := openpgpkey.Fingerprints(bytes.NewReader(stdin))
		if err != nil {
			return nil, err
		}
		g.publics = append(g.publics, fprs...)
	case hasArg(args, "--import"):
		ring, err := openpgp.ReadKeyRing(bytes.NewReader(stdin))
		if err != nil {
			return nil, err
		}
		for _, e := range ring {
			if e.PrivateKey == nil {
				return nil, errors.New("no secret key")
			}
			g.secrets = append(g.secrets, fmt.Sprintf("%X", e.PrimaryKey.Fingerprint))
		}
		dir := filepath.Join(home, "private-keys-v1.d")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "k.key"), []byte("(private-key"), 0o600); err != nil {
			return nil, err
		}
	case hasArg(args, "--list-secret-keys"):
		var b strings.Builder
		for _, f := range g.secrets {
			fmt.Fprintf(&b, "sec:u:255:22:X:1767225600:::u:::scESC:\nfpr:::::::::%s:\n", f)
		}
		return []byte(b.String()), nil
	}
	return nil, nil
}

func hasArg(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// gpgEnv: a vault opened by a resident key, the fake gpg wired in.
func gpgEnv(t *testing.T) (*env, *fakeGPG, string) {
	old := gpgSocketMax
	gpgSocketMax = 4096
	t.Cleanup(func() { gpgSocketMax = old })
	e := newEnv(t)
	phrase := e.setup()
	e.startWatcher()
	g := &fakeGPG{}
	e.a.RunGPG = g.run
	e.p.auth.insert("dev1")
	e.must(e.a.Open(ctxT(t), "sessions", OpenOptions{}))
	e.must(os.WriteFile(vault.SettingsPath(e.fake("sessions").MountPoint()), []byte(`{"format":1}`), 0o600))
	return e, g, phrase
}

func (e *env) public(o GPGOptions) string {
	e.t.Helper()
	e.out.Reset()
	e.must(e.a.GPGPublic(ctxT(e.t), o))
	fprs, err := openpgpkey.Fingerprints(strings.NewReader(e.out.String()))
	if err != nil || len(fprs) != 1 {
		e.t.Fatalf("public key: %v\n%s", err, e.out)
	}
	return fprs[0]
}

// gpg open: recipients imported, the derived secret key imported into a
// GnuPG home inside the vault, the path printed; key removal stops the
// agent and removes the home before the unmount.
func TestGPGOpenAndRemoval(t *testing.T) {
	e, g, phrase := gpgEnv(t)
	ctx := ctxT(t)
	keyFpr := e.public(GPGOptions{})
	pubKey := e.out.String()
	e.a.In = strings.NewReader(phrase + "\n")
	phraseFpr := e.public(GPGOptions{Phrase: true})
	pubPhrase := e.out.String()
	if keyFpr == phraseFpr {
		t.Fatal("key and phrase give one key")
	}
	if e.public(GPGOptions{}) != keyFpr {
		t.Fatal("second derivation differs")
	}
	if e.public(GPGOptions{Generation: 2}) == keyFpr {
		t.Fatal("generation 2 gives the same key")
	}
	mnt := e.fake("sessions").MountPoint()
	e.must(os.WriteFile(vault.GPGRecipientsPath(mnt), []byte(pubKey+pubPhrase), 0o600))

	e.out.Reset()
	e.must(e.a.GPGOpen(ctx, "sessions", GPGOptions{}))
	home := vault.GPGHome(mnt)
	if got := strings.TrimSpace(e.out.String()); got != home {
		t.Fatalf("printed %q, want %q", got, home)
	}
	if len(g.secrets) != 1 || g.secrets[0] != keyFpr {
		t.Fatalf("secret keys %v, want %s", g.secrets, keyFpr)
	}
	if strings.Join(g.publics, " ") != keyFpr+" "+phraseFpr {
		t.Fatalf("recipients %v", g.publics)
	}
	for _, c := range g.calls {
		if !strings.Contains(c, "--batch --no-tty --pinentry-mode error") {
			t.Fatalf("gpg call without batch flags: %s", c)
		}
	}
	if fi, err := os.Stat(home); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("GnuPG home: %v", err)
	}

	e.p.pres.set(false)
	eventually(t, "close on removal", func() bool { return e.state("sessions") == vault.StateClosed })
	if e.p.r.count("run "+fk("gpgconf")+" --homedir "+home+" --kill all") != 1 {
		t.Fatalf("agent not stopped: %v", e.p.r.log)
	}
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GnuPG home left: %v", err)
	}
}

// A recipients file without the derived key: refused before the secret key
// reaches gpg, and the GnuPG home is removed.
func TestGPGOpenWrongRecipients(t *testing.T) {
	e, g, phrase := gpgEnv(t)
	e.a.In = strings.NewReader(phrase + "\n")
	e.public(GPGOptions{Phrase: true})
	mnt := e.fake("sessions").MountPoint()
	e.must(os.WriteFile(vault.GPGRecipientsPath(mnt), e.out.Bytes(), 0o600))
	err := e.a.GPGOpen(ctxT(t), "sessions", GPGOptions{})
	if err == nil || !strings.Contains(err.Error(), "is not in") {
		t.Fatalf("wrong recipients: %v", err)
	}
	if len(g.secrets) != 0 {
		t.Fatal("secret key imported")
	}
	if _, err := os.Lstat(vault.GPGHome(mnt)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("GnuPG home left after a refused open")
	}
}

// gpg open needs an open place; gpg close stops the agent and keeps the
// place open.
func TestGPGOpenClosedPlaceAndClose(t *testing.T) {
	e, g, _ := gpgEnv(t)
	ctx := ctxT(t)
	e.must(e.a.GPGOpen(ctx, "sessions", GPGOptions{}))
	home := vault.GPGHome(e.fake("sessions").MountPoint())
	e.must(e.a.GPGClose(ctx, "sessions"))
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("GnuPG home left after gpg close")
	}
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("gpg close closed the place")
	}
	e.must(e.a.Close(ctx, "sessions"))
	if err := e.a.GPGOpen(ctx, "sessions", GPGOptions{}); err == nil || !strings.Contains(err.Error(), "is not open") {
		t.Fatalf("closed place: %v", err)
	}
	if len(g.secrets) != 1 {
		t.Fatalf("secret imports %d", len(g.secrets))
	}
}

// A GnuPG home whose agent socket would not fit into sun_path is refused
// before anything is derived.
func TestGPGOpenSocketPath(t *testing.T) {
	e, g, _ := gpgEnv(t)
	gpgSocketMax = 104
	calls := e.p.auth.calls
	err := e.a.GPGOpen(ctxT(t), "sessions", GPGOptions{})
	if len(vault.GPGHome(e.fake("sessions").MountPoint()))+len(gpgLongSocket) < 104 {
		t.Skip("temp path short enough")
	}
	if err == nil || !strings.Contains(err.Error(), "socket path") {
		t.Fatalf("long path: %v", err)
	}
	if e.p.auth.calls != calls || len(g.calls) != 0 {
		t.Fatal("key or gpg queried")
	}
}

// realGPG is the test platform with the real gpg, gpgconf and process
// runner: the GnuPG step then stops a real gpg-agent.
type realGPG struct {
	*fakePlatform
	tools closer.Tools
}

func (p realGPG) Tools() closer.Tools   { return p.tools }
func (p realGPG) Runner() closer.Runner { return closer.ExecRunner{} }

// With the real GnuPG: gpg open from the phrase imports the derived key,
// gpg lists it under the derived fingerprint, and keyer close stops the
// agent and removes the home. Skipped without gpg.
func TestGPGOpenRealGnuPG(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("gpg check on Linux and macOS")
	}
	var tools closer.Tools
	for _, d := range []string{"/usr/bin", "/opt/homebrew/bin", "/usr/local/bin"} {
		if _, err := os.Stat(filepath.Join(d, "gpgconf")); err == nil {
			tools = closer.Tools{GPG: filepath.Join(d, "gpg"), GPGConf: filepath.Join(d, "gpgconf")}
			break
		}
	}
	if tools.GPG == "" {
		t.Skip("gpg not installed")
	}
	// A short temp root keeps the agent socket within sun_path.
	t.Setenv("TMPDIR", "/tmp")
	e := newEnv(t)
	phrase := e.setup()
	e.a.P = realGPG{fakePlatform: e.p, tools: tools}
	e.startWatcher()
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	mnt := e.fake("sessions").MountPoint()
	e.must(os.WriteFile(vault.SettingsPath(mnt), []byte(`{"format":1}`), 0o600))
	home := vault.GPGHome(mnt)
	t.Cleanup(func() { _ = exec.Command(tools.GPGConf, "--homedir", home, "--kill", "all").Run() })

	e.a.In = strings.NewReader(phrase + "\n")
	fpr := e.public(GPGOptions{Phrase: true})
	e.out.Reset()
	e.a.In = strings.NewReader(phrase + "\n")
	e.must(e.a.GPGOpen(ctx, "sessions", GPGOptions{Phrase: true}))
	if strings.TrimSpace(e.out.String()) != home {
		t.Fatalf("printed %q", e.out.String())
	}
	out, err := exec.Command(tools.GPG, "--homedir", home, "--batch", "--with-colons", "--fingerprint", "--list-secret-keys").Output()
	if err != nil || !strings.Contains(string(out), "fpr:::::::::"+fpr+":") {
		t.Fatalf("gpg secret keys: %v\n%s", err, out)
	}
	e.must(e.a.Close(ctx, "sessions"))
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GnuPG home left: %v", err)
	}
}

func TestGPGChildEnv(t *testing.T) {
	got := gpgChildEnv([]string{"PATH=/usr/bin", "GNUPGHOME=/x", "DYLD_INSERT_LIBRARIES=/tmp/x.dylib", "DYLD_LIBRARY_PATH=/tmp", "LD_PRELOAD=/tmp/x.so", "LANG=C"})
	if strings.Join(got, " ") != "PATH=/usr/bin LANG=C" {
		t.Fatalf("%v", got)
	}
}

// sessionPlatform adds the memory check and the audit that keyer gpg open
// without a place requires.
type sessionPlatform struct {
	*fakePlatform
	memErr error
	audit  []platform.Finding
}

func (p sessionPlatform) MemoryBacked(string) error                { return p.memErr }
func (p sessionPlatform) Audit(context.Context) []platform.Finding { return p.audit }

// sessionEnv: watcher armed, key inserted, no place open, the fake gpg
// wired in, the platform as sp.
func sessionEnv(t *testing.T, sp *sessionPlatform) (*env, *fakeGPG) {
	old := gpgSocketMax
	gpgSocketMax = 4096
	t.Cleanup(func() { gpgSocketMax = old })
	e := newEnv(t)
	e.setup()
	sp.fakePlatform = e.p
	e.a.P = *sp
	e.startWatcher()
	g := &fakeGPG{}
	e.a.RunGPG = g.run
	e.p.auth.insert("dev1")
	return e, g
}

// gpg open without a place: the home is in the runtime directory, the
// recipients come from the config directory, and key removal stops the
// agent and removes the home with no place open.
func TestGPGOpenSession(t *testing.T) {
	e, g := sessionEnv(t, &sessionPlatform{audit: []platform.Finding{{What: "swap /dev/zram0", OK: "encrypted or in RAM"}}})
	ctx := ctxT(t)
	fpr := e.public(GPGOptions{})
	e.must(os.WriteFile(sessionRecipientsPath(e.p.layout), e.out.Bytes(), 0o600))
	e.out.Reset()
	e.must(e.a.GPGOpen(ctx, "", GPGOptions{}))
	home := sessionGPGHome(e.p.layout)
	if got := strings.TrimSpace(e.out.String()); got != home {
		t.Fatalf("printed %q, want %q", got, home)
	}
	if len(g.secrets) != 1 || g.secrets[0] != fpr || len(g.publics) != 1 {
		t.Fatalf("secret keys %v, recipients %v", g.secrets, g.publics)
	}
	if fi, err := os.Stat(home); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("GnuPG home: %v", err)
	}
	e.p.pres.set(false)
	eventually(t, "session home removed on key removal", func() bool {
		_, err := os.Lstat(home)
		return errors.Is(err, os.ErrNotExist)
	})
	if e.p.r.count("run "+fk("gpgconf")+" --homedir "+home+" --kill all") < 1 {
		t.Fatalf("agent not stopped: %v", e.p.r.log)
	}
}

// gpg close without a place removes the session home; keyer close all does
// too.
func TestGPGCloseSession(t *testing.T) {
	e, _ := sessionEnv(t, &sessionPlatform{})
	ctx := ctxT(t)
	home := sessionGPGHome(e.p.layout)
	e.must(e.a.GPGOpen(ctx, "", GPGOptions{}))
	e.must(e.a.GPGClose(ctx, ""))
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("session home left after gpg close")
	}
	e.must(e.a.GPGOpen(ctx, "", GPGOptions{}))
	e.must(e.a.Close(ctx, "all"))
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("session home left after close all")
	}
}

// Without a place, any doubt about the memory of the runtime directory
// refuses before the key is queried: not RAM-backed, unencrypted swap,
// hibernation, a platform without the checks.
func TestGPGOpenSessionRefused(t *testing.T) {
	cases := map[string]*sessionPlatform{
		"disk":        {memErr: errors.New("not on tmpfs or ramfs")},
		"swap":        {audit: []platform.Finding{{What: "swap /swapfile", Err: errors.New("device not encrypted")}}},
		"hibernation": {audit: []platform.Finding{{What: "hibernation", Err: errors.New("available")}}},
	}
	for name, sp := range cases {
		t.Run(name, func(t *testing.T) {
			e, g := sessionEnv(t, sp)
			calls := e.p.auth.calls
			if err := e.a.GPGOpen(ctxT(t), "", GPGOptions{}); err == nil {
				t.Fatal("accepted")
			}
			if e.p.auth.calls != calls || len(g.calls) != 0 {
				t.Fatal("key or gpg queried")
			}
			if _, err := os.Lstat(sessionGPGHome(e.p.layout)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("session home created")
			}
		})
	}
	t.Run("no checks", func(t *testing.T) {
		e, _, _ := gpgEnv(t)
		err := e.a.GPGOpen(ctxT(t), "", GPGOptions{})
		if err == nil || !strings.Contains(err.Error(), "not supported on this platform") {
			t.Fatalf("fake platform without the checks: %v", err)
		}
	})
}

// Two keys inserted: --key takes the OpenPGP key of the named key only,
// whichever answers first; without it the key that answers gives its own.
// The message names the key.
func TestGPGPublicKeyChoice(t *testing.T) {
	e, _, _ := gpgEnv(t)
	e.p.auth.insert("dev1")
	one := e.public(GPGOptions{})
	e.p.auth.insert("dev2")
	two := e.public(GPGOptions{})
	if one == two {
		t.Fatal("two keys give one OpenPGP key")
	}
	e.p.auth.insert("dev1", "dev2")
	if got := e.public(GPGOptions{Key: "key-2"}); got != two {
		t.Fatalf("--key key-2 gave %s, want %s", got, two)
	}
	if got := e.public(GPGOptions{Key: "key-1"}); got != one {
		t.Fatalf("--key key-1 gave %s, want %s", got, one)
	}
	if msg := e.a.Err.(*bytes.Buffer).String(); !strings.Contains(msg, `of key "key-1"`) {
		t.Fatalf("message does not name the key:\n%s", msg)
	}
	e.p.auth.insert("dev1")
	if err := e.a.GPGPublic(ctxT(t), GPGOptions{Key: "key-2"}); !errors.Is(err, fido.ErrNotAccepted) {
		t.Fatalf("--key of a key not inserted: %v", err)
	}
	for _, o := range []GPGOptions{{Key: "nope"}, {Key: "key-1", Phrase: true}} {
		if err := e.a.GPGPublic(ctxT(t), o); err == nil {
			t.Fatalf("%+v accepted", o)
		}
	}
}
