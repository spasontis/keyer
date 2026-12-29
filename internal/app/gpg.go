package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/openpgpkey"
	"github.com/spasontis/keyer/internal/platform"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
)

// GPGOptions holds the keyer gpg parameters.
type GPGOptions struct {
	// PIN makes the libfido2 tool ask for the PIN, as in OpenOptions.
	PIN bool
	// Phrase derives the key from a recovery phrase instead of the key.
	Phrase bool
	// Generation selects the derived key; 0 means 1.
	Generation int
	// Key, when set, is the keys.json label of the hardware key whose
	// OpenPGP key is wanted: an answer of another inserted key is skipped,
	// and the request waits for a touch of this one. Empty means any
	// inserted key with a Keyer credential, the one that is touched.
	Key string
}

func (o GPGOptions) generation() int {
	if o.Generation == 0 {
		return 1
	}
	return o.Generation
}

// gpgSocketMax bounds the GnuPG home path plus the longest agent socket
// name: gpg-agent does not start when the socket path exceeds sun_path (104
// bytes on macOS, 108 on Linux; the smaller one is used everywhere). Tests
// with long temp paths raise it: their gpg is fake.
var gpgSocketMax = 104

const (
	gpgLongSocket = "/S.gpg-agent.browser"
	// gpgSecretMax is the locked buffer for the binary secret key; the
	// derived key is under 1 KiB.
	gpgSecretMax = 8 << 10
	// gpgRecipientsMax bounds the recipients file.
	gpgRecipientsMax = 1 << 20
	gpgTimeout       = 30 * time.Second
)

// gpgSource names the source of a derived OpenPGP key: the journal tag
// (user ID tag or the phrase) and the keys.json label of the hardware key
// that answered, empty when keys.json does not name it.
type gpgSource struct {
	tag, label string
}

// String is the source for messages: the label when known, else the tag.
func (s gpgSource) String() string {
	if s.label != "" {
		return fmt.Sprintf("key %q", s.label)
	}
	if s.tag == PhraseLabel {
		return "the phrase"
	}
	return "key user " + s.tag
}

// keySource names the hardware key of a user ID by its keys.json label; an
// unreadable keys.json leaves only the tag.
func (a *App) keySource(uid []byte) gpgSource {
	src := gpgSource{tag: userTag(uid)}
	if l, err := a.layout(); err == nil {
		if keys, err := config.LoadKeyList(l.Keys()); err == nil {
			if k, ok := keys.ByUserID(uid); ok {
				src.label = k.Label
			}
		}
	}
	return src
}

// gpgAccept returns the Accept of a request limited to the key labeled
// label in keys.json; nil for an empty label.
func gpgAccept(keys *config.KeyList, label string) (func([]byte) bool, error) {
	if label == "" {
		return nil, nil
	}
	k, ok := keys.Key(label)
	switch {
	case !ok:
		return nil, fmt.Errorf("key %q not in the key list", label)
	case !k.Resident || len(k.UserID) == 0:
		return nil, fmt.Errorf("key %q has no resident credential: the OpenPGP key comes from the resident one", label)
	}
	uid := append([]byte(nil), k.UserID...)
	return func(got []byte) bool { return string(got) == string(uid) }, nil
}

// deriveGPG derives the OpenPGP key from a touch of a resident credential
// or from a recovery phrase.
func (a *App) deriveGPG(ctx context.Context, j journal.Writer, name string, o GPGOptions) (*openpgpkey.Key, gpgSource, error) {
	gen := o.generation()
	if o.PIN && o.Phrase {
		return nil, gpgSource{}, errors.New("--pin and --phrase are mutually exclusive")
	}
	if o.Phrase && o.Key != "" {
		return nil, gpgSource{}, errors.New("--key and --phrase are mutually exclusive")
	}
	if o.Phrase {
		if err := j.Write(journal.Entry{Event: journal.GPGRequest, Place: name, Slot: PhraseLabel}); err != nil {
			return nil, gpgSource{}, fmt.Errorf("journal: %w", err)
		}
		e, err := a.readPhrase()
		if err != nil {
			return nil, gpgSource{}, err
		}
		defer e.Destroy()
		k, err := openpgpkey.Derive(openpgpkey.FromPhrase, e, gen)
		return k, gpgSource{tag: PhraseLabel}, err
	}
	if o.PIN {
		if f, ok := a.In.(*os.File); !ok || !a.isTerminal(f) {
			return nil, gpgSource{}, errors.New("--pin requires a terminal: the PIN is entered into the libfido2 tool")
		}
	}
	input, err := openpgpkey.PRFInput(gen)
	if err != nil {
		return nil, gpgSource{}, err
	}
	l, err := a.layout()
	if err != nil {
		return nil, gpgSource{}, err
	}
	keys, err := config.LoadKeyList(l.Keys())
	if err != nil {
		return nil, gpgSource{}, err
	}
	accept, err := gpgAccept(keys, o.Key)
	if err != nil {
		return nil, gpgSource{}, err
	}
	auth, err := a.authenticator(keys)
	if err != nil {
		return nil, gpgSource{}, err
	}
	prompt := name
	if prompt == "" {
		prompt = "OpenPGP key"
	}
	if o.Key != "" {
		prompt += ", key " + o.Key
	}
	done := a.promptTouch(ctx, prompt)
	d, err := a.requestResident(ctx, j, journal.GPGRequest, name, auth, o.Key, fido.PRFSalt(input), nil, o.PIN, accept)
	if errors.Is(err, fido.ErrNotAccepted) {
		err = fmt.Errorf("%w: the key that answered is not %q", err, o.Key)
	}
	done(err)
	err = pinHint(err, o.PIN, "keyer gpg ...")
	if err != nil {
		return nil, gpgSource{}, err
	}
	defer d.HMAC.Destroy()
	src := gpgSource{tag: userTag(d.UserID)}
	if k, ok := keys.ByUserID(d.UserID); ok {
		src.label = k.Label
	}
	k, err := openpgpkey.Derive(openpgpkey.FromKey, d.HMAC, gen)
	return k, src, err
}

// GPGPublic implements keyer gpg public: the armored public key to stdout,
// for the recipients of an encrypted repository; the fingerprints to
// stderr.
func (a *App) GPGPublic(ctx context.Context, o GPGOptions) error {
	if err := a.P.Harden(); err != nil {
		return fmt.Errorf("process hardening: %w", err)
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	j, closeJ, err := a.journal(l)
	if err != nil {
		return err
	}
	defer closeJ()
	k, src, err := a.deriveGPG(ctx, j, "", o)
	if err != nil {
		_ = j.Write(journal.Entry{Event: journal.GPGRequest, Result: journal.ResultError, Detail: err.Error()})
		return err
	}
	defer k.Destroy()
	if err := k.WritePublic(a.Out, true); err != nil {
		return err
	}
	_ = j.Write(journal.Entry{Event: journal.GPGRequest, Slot: src.label, Cred: src.tag, Result: journal.ResultOK, Detail: "public"})
	a.say("ok: OpenPGP key %s of %s, encryption subkey %s, generation %d", k.Fingerprint(), src, k.SubkeyFingerprint(), o.generation())
	return nil
}

// GPGOpen implements keyer gpg open [<place>]. With a place, the derived
// secret key goes to a gpg-agent whose GnuPG home is inside the open vault
// of the place, so the key file gpg-agent writes is encrypted at rest with
// the vault and goes away with it. Without a place, the home is in the
// runtime directory, which must be held in RAM with swap encrypted or in
// RAM (sessionGPG): no vault is needed, so a new machine decrypts with the
// key alone. The close sequence stops that agent and removes the home, on
// keyer close and on key removal alike. The GnuPG home path is printed to
// stdout for GNUPGHOME.
func (a *App) GPGOpen(ctx context.Context, name string, o GPGOptions) (err error) {
	if err := a.P.Harden(); err != nil {
		return fmt.Errorf("process hardening: %w", err)
	}
	l, err := a.layout()
	if err != nil {
		return err
	}
	j, closeJ, err := a.journal(l)
	if err != nil {
		return err
	}
	defer closeJ()
	fail := func(e error) error {
		_ = j.Write(journal.Entry{Event: journal.GPGOpen, Place: name, Result: journal.ResultError, Detail: closer.GPGDetail(e)})
		return e
	}
	if err := a.gpgTools(); err != nil {
		return fail(err)
	}
	// The same gate as open: without an armed watcher nothing would stop the
	// agent when the key is removed.
	wc, err := a.watcher(l)
	if err != nil {
		return fail(err)
	}
	st, err := wc.Call(ctx, ipc.Request{Op: ipc.OpPing})
	if err != nil {
		return fail(err)
	}
	if !st.Healthy || !st.KeyPresent {
		return fail(ErrNotArmed)
	}
	var home, rpath string
	what := name
	if name == "" {
		what = "the session"
		if home, err = a.sessionGPG(ctx, l); err != nil {
			return fail(err)
		}
		rpath = sessionRecipientsPath(l)
	} else {
		p, h, err := a.placeWithHeader(l, name)
		if err != nil {
			return fail(err)
		}
		if cur, err := p.v.State(ctx); err != nil || cur != vault.StateOpen {
			return fail(fmt.Errorf("place %q is not open: keyer open %s first", name, name))
		}
		mnt := p.v.MountPoint()
		if err := vault.CheckID(mnt, h.VaultID); err != nil {
			return fail(err)
		}
		home, rpath = vault.GPGHome(mnt), vault.GPGRecipientsPath(mnt)
	}
	if err := gpgSocketFits(home); err != nil {
		return fail(err)
	}
	// A home left by an earlier gpg open, or by a process killed before its
	// close, is replaced before the touch: its agent may hold another
	// generation, and a failed touch leaves no agent.
	if err := a.prepareGPGHome(ctx, home); err != nil {
		return fail(err)
	}
	defer func() {
		if err != nil {
			a.removeGPGHome(ctx, what, home)
		}
	}()

	k, src, err := a.deriveGPG(ctx, j, name, o)
	if err != nil {
		return fail(err)
	}
	defer k.Destroy()
	fpr, err := a.importGPG(ctx, what, rpath, home, k)
	if err != nil {
		return fail(err)
	}
	if err := j.Write(journal.Entry{Event: journal.GPGOpen, Place: name, Slot: src.label, Cred: src.tag, Result: journal.ResultOK}); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	fmt.Fprintln(a.Out, home)
	a.say("ok: OpenPGP key %s of %s in the gpg-agent of %s; GNUPGHOME is the path above. Key removal and keyer close stop the agent", fpr, src, what)
	return nil
}

// gpgTools checks that gpg and gpgconf were found.
func (a *App) gpgTools() error {
	tools := a.P.Tools()
	if !filepath.IsAbs(tools.GPG) || !filepath.IsAbs(tools.GPGConf) {
		return errors.New("gpg and gpgconf not found")
	}
	return nil
}

// gpgSocketFits checks that the agent socket of home fits sun_path.
func gpgSocketFits(home string) error {
	if n := len(home) + len(gpgLongSocket); n >= gpgSocketMax {
		return fmt.Errorf("GnuPG home %s: agent socket path %d bytes, limit %d", home, n, gpgSocketMax-1)
	}
	return nil
}

// prepareGPGHome stops the agent of an earlier home and creates the home
// afresh, mode 0700.
func (a *App) prepareGPGHome(ctx context.Context, home string) error {
	if err := closer.StopGPG(ctx, a.P.Runner(), a.P.Tools().GPGConf, home); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(home), 0o700); err != nil {
		return err
	}
	return os.Mkdir(home, 0o700)
}

// removeGPGHome stops the agent of home and removes the home after a
// failure; ctx may already be canceled. what names the owner in messages.
func (a *App) removeGPGHome(ctx context.Context, what, home string) {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gpgTimeout)
	defer cancel()
	if err := closer.StopGPG(sctx, a.P.Runner(), a.P.Tools().GPGConf, home); err != nil {
		a.say("error: GnuPG home of %s not removed: %v", what, err)
	}
}

// importGPG imports the recipients file rpath and the derived secret key k
// into the prepared home and checks that gpg lists the key. Returns the
// fingerprint. what names the place or the session in messages.
func (a *App) importGPG(ctx context.Context, what, rpath, home string, k *openpgpkey.Key) (string, error) {
	fpr := k.Fingerprint()

	gpg := func(stdin []byte, args ...string) ([]byte, error) {
		argv := append([]string{a.P.Tools().GPG, "--homedir", home, "--batch", "--no-tty", "--pinentry-mode", "error"}, args...)
		gctx, cancel := context.WithTimeout(ctx, gpgTimeout)
		defer cancel()
		return a.runGPG(gctx, argv, stdin)
	}
	rdata, rerr := readLimited(rpath, gpgRecipientsMax)
	switch {
	case errors.Is(rerr, os.ErrNotExist):
		a.say("WARNING: %s: no recipients file %s; only the derived key is imported", what, rpath)
	case rerr != nil:
		return "", fmt.Errorf("recipients file: %w", rerr)
	default:
		fprs, err := openpgpkey.Fingerprints(bytes.NewReader(rdata))
		if err != nil {
			return "", fmt.Errorf("recipients file: %w", err)
		}
		found := false
		for _, f := range fprs {
			found = found || f == fpr
		}
		// A key that is not among the recipients would encrypt pushes to a
		// set that excludes this key, or come from the wrong generation or
		// phrase: refused before gpg sees it.
		if !found {
			return "", fmt.Errorf("the derived key %s is not in %s: another key, generation or phrase", fpr, rpath)
		}
		if _, err := gpg(rdata, "--import"); err != nil {
			return "", fmt.Errorf("recipients import: %w", err)
		}
	}

	buf, err := secret.NewLocked(gpgSecretMax)
	if err != nil {
		return "", err
	}
	w := &lockedWriter{b: buf.Bytes()}
	werr := k.WriteSecret(w)
	if werr == nil {
		_, werr = gpg(w.b[:w.n], "--import")
	}
	buf.Destroy()
	if werr != nil {
		return "", fmt.Errorf("secret key import: %w", werr)
	}
	out, err := gpg(nil, "--with-colons", "--fingerprint", "--list-secret-keys", fpr)
	if err != nil || !bytes.Contains(out, []byte("fpr:::::::::"+fpr+":")) {
		return "", fmt.Errorf("gpg does not list secret key %s: %v", fpr, err)
	}
	return fpr, nil
}

// gpgWithOpenDetail marks the journal lines of an open whose touch also
// gave the OpenPGP key.
const gpgWithOpenDetail = "with-openpgp"

// gpgWith is the OpenPGP key request that rides on the touch of an open
// (machine.json gpg_with_open): its salt goes to the key next to the slot
// salt, the second output comes back in out.
type gpgWith struct {
	gen  int
	salt [32]byte
	out  *secret.Buffer
	user []byte
}

func (g *gpgWith) destroy() {
	if g != nil && g.out != nil {
		g.out.Destroy()
		g.out = nil
	}
}

// gpgWithOpen returns the OpenPGP request for an open of the place, or nil
// when machine.json does not name the place. An unreadable machine.json is
// a WARNING: the open goes on with one salt, gpg open still works.
func (a *App) gpgWithOpen(l config.Layout, name string) *gpgWith {
	m, err := config.LoadMachine(l.Machine())
	if err != nil {
		a.say("WARNING: %v; the OpenPGP key is not loaded with this open", err)
		return nil
	}
	gen := m.GPGWithOpen[name]
	if gen == 0 {
		return nil
	}
	in, err := openpgpkey.PRFInput(gen)
	if err != nil {
		a.say("WARNING: gpg_with_open: %v; the OpenPGP key is not loaded with this open", err)
		return nil
	}
	return &gpgWith{gen: gen, salt: fido.PRFSalt(in)}
}

// gpgAfterOpen loads the OpenPGP key from the second output of the open
// touch into the agent of the place, as gpg open does. The place stays open
// whatever happens here: a failure is a WARNING and a journal line, no
// agent is left, and keyer gpg open asks the key again.
func (a *App) gpgAfterOpen(ctx context.Context, j journal.Writer, name, mnt string, gw *gpgWith) {
	fpr, err := func() (fpr string, err error) {
		if err := a.gpgTools(); err != nil {
			return "", err
		}
		home := vault.GPGHome(mnt)
		if err := gpgSocketFits(home); err != nil {
			return "", err
		}
		k, err := openpgpkey.Derive(openpgpkey.FromKey, gw.out, gw.gen)
		gw.destroy()
		if err != nil {
			return "", err
		}
		defer k.Destroy()
		if err := a.prepareGPGHome(ctx, home); err != nil {
			return "", err
		}
		defer func() {
			if err != nil {
				a.removeGPGHome(ctx, name, home)
			}
		}()
		return a.importGPG(ctx, name, vault.GPGRecipientsPath(mnt), home, k)
	}()
	if err != nil {
		_ = j.Write(journal.Entry{Event: journal.GPGOpen, Place: name, Result: journal.ResultError, Detail: closer.GPGDetail(err)})
		a.say("WARNING: %s: OpenPGP key not loaded with the open: %v; keyer gpg open %s asks the key again", name, err, name)
		return
	}
	src := a.keySource(gw.user)
	_ = j.Write(journal.Entry{Event: journal.GPGOpen, Place: name, Slot: src.label, Cred: src.tag, Result: journal.ResultOK, Detail: gpgWithOpenDetail})
	a.say("ok: OpenPGP key %s of %s in the gpg-agent of %s, same touch", fpr, src, name)
}

// GPGClose implements keyer gpg close [<place>]: stops the agent of the
// GnuPG home in the place, or of the session home without a place, and
// removes the home, without closing the place.
func (a *App) GPGClose(ctx context.Context, name string) error {
	l, err := a.layout()
	if err != nil {
		return err
	}
	j, closeJ, err := a.journal(l)
	if err != nil {
		return err
	}
	defer closeJ()
	home, what := sessionGPGHome(l), "the session"
	if name != "" {
		p, _, err := a.placeWithHeader(l, name)
		if err != nil {
			return err
		}
		if cur, err := p.v.State(ctx); err != nil || cur != vault.StateOpen {
			a.say("ok: %s is not open; its GnuPG home is removed at the next gpg open or close", name)
			return nil
		}
		home, what = vault.GPGHome(p.v.MountPoint()), name
	}
	tools := a.P.Tools()
	err = closer.StopGPG(ctx, a.P.Runner(), tools.GPGConf, home)
	e := journal.Entry{Event: journal.GPGClose, Place: name, Result: journal.ResultOK}
	if err != nil {
		e.Result, e.Detail = journal.ResultError, closer.GPGDetail(err)
	}
	_ = j.Write(e)
	if err != nil {
		return err
	}
	a.say("ok: gpg-agent of %s stopped, GnuPG home removed", what)
	return nil
}

// sessionGPGHome is the GnuPG home of keyer gpg open without a place.
func sessionGPGHome(l config.Layout) string { return filepath.Join(l.Run, "gpg") }

// sessionRecipientsPath is the recipients file of the session home: public
// keys only, so it lives with keys.json.
func sessionRecipientsPath(l config.Layout) string {
	return filepath.Join(l.Config, "gpg-recipients.asc")
}

// sessionGPG checks that a GnuPG home outside the vaults keeps the key in
// memory only and returns the home. gpg-agent writes the imported key to
// private-keys-v1.d without a passphrase: the runtime directory must be on
// tmpfs or ramfs, and its pages must not reach disk through unencrypted
// swap or a hibernation image. Any doubt refuses: then only a GnuPG home
// inside a vault is allowed.
func (a *App) sessionGPG(ctx context.Context, l config.Layout) (string, error) {
	mh, ok := a.P.(platform.MemoryHome)
	if !ok {
		return "", errors.New("keyer gpg open without a place is not supported on this platform: open a place and run keyer gpg open <place>")
	}
	if err := mh.MemoryBacked(l.Run); err != nil {
		return "", fmt.Errorf("keyer gpg open without a place: %w; open a place and run keyer gpg open <place>", err)
	}
	au, ok := a.P.(platform.Auditor)
	if !ok {
		return "", errors.New("keyer gpg open without a place: swap and hibernation cannot be checked on this platform")
	}
	for _, f := range au.Audit(ctx) {
		if f.Err != nil && (strings.HasPrefix(f.What, "swap") || f.What == "hibernation") {
			return "", fmt.Errorf("keyer gpg open without a place: %s: %w", f.What, f.Err)
		}
	}
	return sessionGPGHome(l), nil
}

// runGPG runs gpg. stdin goes through bytes.Reader, whose WriteTo writes
// to the pipe without an intermediate copy. The environment is inherited
// without GNUPGHOME (--homedir names the home) and without the dynamic
// loader variables (gpgChildEnv).
func (a *App) runGPG(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if a.RunGPG != nil {
		return a.RunGPG(ctx, argv, stdin)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = gpgChildEnv(os.Environ())
	cmd.Stdin = bytes.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, n: 1 << 20}
	var errb bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &errb, n: 4096}
	// gpg starts gpg-agent as a daemon; should it keep a pipe open, Wait
	// returns after this delay instead of hanging.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(argv[0]), err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// lockedWriter fills a locked buffer of fixed capacity; more is an error
// rather than a growth that leaves copies of the secret on the heap.
type lockedWriter struct {
	b []byte
	n int
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	if len(p) > len(w.b)-w.n {
		return 0, errors.New("secret key larger than the locked buffer")
	}
	w.n += copy(w.b[w.n:], p)
	return len(p), nil
}

type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	n := len(p)
	if l.n <= 0 {
		return n, nil
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	l.n -= len(p)
	_, err := l.w.Write(p)
	return n, err
}

// readLimited reads a file of at most max bytes.
func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: more than %d bytes", path, max)
	}
	return data, nil
}

// gpgChildEnv drops GNUPGHOME and the dynamic loader variables from env. gpg
// reads the derived secret key from stdin and starts gpg-agent, which keeps
// it; neither is built with the hardened runtime, so DYLD_INSERT_LIBRARIES
// or LD_PRELOAD from the caller would load foreign code into both.
func gpgChildEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		if strings.HasPrefix(kv, "GNUPGHOME=") || strings.HasPrefix(kv, "DYLD_") || strings.HasPrefix(kv, "LD_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}
