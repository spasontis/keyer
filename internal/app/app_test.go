package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/platform"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/vault/vaulttest"
	"github.com/spasontis/keyer/internal/watch"
)

// fakeDir is an absolute directory on every OS for fake tool paths.
var fakeDir = func() string {
	if runtime.GOOS == "windows" {
		return `C:\fake`
	}
	return "/fake"
}()

func fk(name string) string { return filepath.Join(fakeDir, name) }

// fakeAuth provides fake keys: hmac-secret output = HMAC(device key,
// cred_id || salt), for a resident credential HMAC(device key, user_id ||
// salt). A credential answers only on its own device.
type fakeAuth struct {
	mu       sync.Mutex
	inserted map[string]bool     // device inserted
	creds    map[string]string   // cred_id -> device
	rks      map[string][][]byte // device -> user IDs of resident credentials
	calls    int
	n        int
	// before is called before the assertion: journal check.
	before func()
	// afterDiscover is called after a resident assertion, outside the lock:
	// a key swap in the middle of slot add.
	afterDiscover func()
	// uvMisses is the number of next requests that end in a fingerprint miss.
	uvMisses int
	// timeouts is the number of next requests that end in a touch timeout.
	timeouts int
	// makes counts credential creation requests; makeFails are the errors
	// of the next ones, before the probe misses reach them.
	makes     int
	makeFails []error
}

// miss spends one planned fingerprint miss.
func (f *fakeAuth) miss() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.timeouts > 0 {
		f.timeouts--
		f.calls++
		return &fido.Error{Code: "FIDO_ERR_ACTION_TIMEOUT", Err: fido.ErrTimeout}
	}
	if f.uvMisses == 0 {
		return nil
	}
	f.uvMisses--
	f.calls++
	return &fido.Error{Code: "FIDO_ERR_UV_INVALID", Err: fido.ErrUVRequired}
}

func (f *fakeAuth) Discover(_ context.Context, req fido.DiscoverRequest) (fido.Discovered, error) {
	if f.before != nil {
		f.before()
	}
	if err := f.miss(); err != nil {
		return fido.Discovered{}, err
	}
	d, err := f.discover(req)
	if f.afterDiscover != nil {
		f.afterDiscover()
	}
	return d, err
}

func (f *fakeAuth) discover(req fido.DiscoverRequest) (fido.Discovered, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	var devs []string
	for d, in := range f.inserted {
		if in {
			devs = append(devs, d)
		}
	}
	if len(devs) == 0 {
		return fido.Discovered{}, fido.ErrNoDevice
	}
	sort.Strings(devs)
	for _, dev := range devs {
		uids := f.rks[dev]
		switch {
		case len(uids) == 0:
			continue
		case len(uids) > 1:
			return fido.Discovered{}, fido.ErrManyCredentials
		}
		if req.Accept != nil && !req.Accept(uids[0]) {
			continue
		}
		out := func(salt []byte) *secret.Buffer {
			m := hmac.New(sha256.New, []byte("device "+dev))
			m.Write(uids[0])
			m.Write(salt)
			return secret.Take(m.Sum(nil))
		}
		d := fido.Discovered{UserID: append([]byte(nil), uids[0]...), HMAC: out(req.Salt[:]), Device: fido.Device{Path: dev}}
		if req.Salt2 != nil {
			d.HMAC2 = out(req.Salt2[:])
		}
		return d, nil
	}
	if req.Accept != nil {
		for _, dev := range devs {
			if len(f.rks[dev]) == 1 {
				return fido.Discovered{}, fido.ErrNotAccepted
			}
		}
	}
	return fido.Discovered{}, fido.ErrNoCredentials
}

func (f *fakeAuth) Name() string { return "fake" }

func (f *fakeAuth) Devices(context.Context) ([]fido.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fido.Device
	for d, in := range f.inserted {
		if in {
			out = append(out, fido.Device{Path: d, VID: 0x1050, PID: 0x0406})
		}
	}
	return out, nil
}

func (f *fakeAuth) insert(devs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inserted = map[string]bool{}
	for _, d := range devs {
		f.inserted[d] = true
	}
}

func (f *fakeAuth) HMACSecret(_ context.Context, req fido.AssertRequest) (*secret.Buffer, error) {
	if f.before != nil {
		f.before()
	}
	if err := f.miss(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if len(f.inserted) == 0 {
		return nil, fido.ErrNoDevice
	}
	dev, ok := f.creds[string(req.CredID)]
	if !ok || !f.inserted[dev] {
		return nil, fido.ErrNoCredentials
	}
	m := hmac.New(sha256.New, []byte("device "+dev))
	m.Write(req.CredID)
	m.Write(req.Salt[:])
	return secret.Take(m.Sum(nil)), nil
}

func (f *fakeAuth) MakeCredential(_ context.Context, req fido.CredentialRequest) (fido.Credential, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.makes++
	if len(f.makeFails) > 0 {
		err := f.makeFails[0]
		f.makeFails = f.makeFails[1:]
		return fido.Credential{}, err
	}
	var dev string
	for d, in := range f.inserted {
		if in {
			dev = d
		}
	}
	if dev == "" {
		return fido.Credential{}, fido.ErrNoDevice
	}
	f.n++
	if req.Resident {
		if f.rks == nil {
			f.rks = map[string][][]byte{}
		}
		f.rks[dev] = append(f.rks[dev], append([]byte(nil), req.UserID...))
		return fido.Credential{ID: []byte(fmt.Sprintf("rk-%d-%s", f.n, dev))}, nil
	}
	id := fmt.Sprintf("cred-%d-%s", f.n, dev)
	if f.creds == nil {
		f.creds = map[string]string{}
	}
	f.creds[id] = dev
	return fido.Credential{ID: []byte(id)}, nil
}

type fakePresence struct {
	mu      sync.Mutex
	present bool
}

func (p *fakePresence) set(v bool) { p.mu.Lock(); p.present = v; p.mu.Unlock() }
func (p *fakePresence) Present(context.Context, []config.USBID) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.present, nil
}

type rec struct {
	mu  sync.Mutex
	log []string
}

func (r *rec) add(s string) { r.mu.Lock(); r.log = append(r.log, s); r.mu.Unlock() }
func (r *rec) count(prefix string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, l := range r.log {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

type recRunner struct{ r *rec }

func (x recRunner) Run(_ context.Context, argv []string) error {
	x.r.add("run " + strings.Join(argv, " "))
	return nil
}

type noProcs struct{}

func (noProcs) Find(context.Context, []string) ([]closer.Proc, error)  { return nil, nil }
func (noProcs) Holders(context.Context, string) ([]closer.Proc, error) { return nil, nil }
func (noProcs) Terminate(closer.Proc) error                            { return nil }
func (noProcs) Kill(closer.Proc) error                                 { return nil }
func (noProcs) Alive(closer.Proc) bool                                 { return false }

// fakePlatform has all parts fake, paths in t.TempDir().
type fakePlatform struct {
	platform.Unimplemented
	layout    config.Layout
	auth      *fakeAuth
	vaults    *vaulttest.Factory
	pres      *fakePresence
	r         *rec
	hardenErr error
	authIDs   *idsLog
	prompt    platform.Prompter
}

// idsLog records the device lists passed to Authenticator.
type idsLog struct {
	mu   sync.Mutex
	last []config.USBID
}

func (l *idsLog) get() []config.USBID {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]config.USBID(nil), l.last...)
}

func (p *fakePlatform) Layout() (config.Layout, error) { return p.layout, nil }
func (p *fakePlatform) Authenticator(ids []config.USBID) (fido.Authenticator, error) {
	if p.authIDs != nil {
		p.authIDs.mu.Lock()
		p.authIDs.last = append([]config.USBID(nil), ids...)
		p.authIDs.mu.Unlock()
	}
	return p.auth, nil
}
func (p *fakePlatform) Backend() string                         { return "fake" }
func (p *fakePlatform) Vault(s vault.Spec) (vault.Vault, error) { return p.vaults.Vault(s) }
func (p *fakePlatform) Presence() (watch.Presence, error)       { return p.pres, nil }
func (p *fakePlatform) Notifier() (watch.Notifier, error)       { return nil, nil }
func (p *fakePlatform) Procs() (closer.Procs, error)            { return noProcs{}, nil }
func (p *fakePlatform) Locker() (closer.Locker, error) {
	return platform.LockerFunc(func(context.Context) error { p.r.add("lock"); return nil }), nil
}
func (p *fakePlatform) Runner() closer.Runner { return recRunner{p.r} }
func (p *fakePlatform) Tools() closer.Tools {
	return closer.Tools{SSH: fk("ssh"), SSHAdd: fk("ssh-add"), GPG: fk("gpg"), GPGConf: fk("gpgconf")}
}
func (p *fakePlatform) IPC() (ipc.Guard, error) {
	// Tests only: the peer is not checked.
	return platform.GuardFuncs{Dir: func(string) error { return nil }, Peer: func(net.Conn) error { return nil }}, nil
}
func (p *fakePlatform) Harden() error { return p.hardenErr }
func (p *fakePlatform) Prompter() (platform.Prompter, error) {
	return p.prompt, nil
}

type env struct {
	t   *testing.T
	a   *App
	p   *fakePlatform
	out *bytes.Buffer
	// tune changes the watcher before it runs.
	tune func(*watch.Watcher)
}

func newEnv(t *testing.T) *env {
	d, err := os.MkdirTemp("", "kapp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	p := &fakePlatform{
		Unimplemented: platform.Unimplemented{Name: "test"},
		layout: config.Layout{Data: filepath.Join(d, "data"), State: filepath.Join(d, "state"),
			Config: filepath.Join(d, "cfg"), Run: filepath.Join(d, "run")},
		auth:    &fakeAuth{},
		vaults:  &vaulttest.Factory{T: t},
		pres:    &fakePresence{present: true},
		r:       &rec{},
		authIDs: &idsLog{},
	}
	out := &bytes.Buffer{}
	a := &App{P: p, In: &phraseLines{}, Out: out, Err: &bytes.Buffer{},
		Terminal: func(any) bool { return true }, TouchTimeout: time.Second, TouchPause: time.Millisecond, VaultTimeout: time.Second}
	return &env{t: t, a: a, p: p, out: out}
}

// testPhrase is the recovery phrase every test vault is created with.
var testPhrase = func() string {
	text, e, err := keyslot.NewPhrase()
	if err != nil {
		panic(err)
	}
	defer text.Destroy()
	defer e.Destroy()
	return string(text.Bytes())
}()

// phraseLines answers every read with testPhrase lines: init reads the
// phrase from stdin.
type phraseLines struct{ off int }

func (r *phraseLines) Read(p []byte) (int, error) {
	line := testPhrase + "\n"
	n := 0
	for n < len(p) {
		c := copy(p[n:], line[r.off:])
		n += c
		r.off = (r.off + c) % len(line)
	}
	return n, nil
}

func ctxT(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// startWatcher starts the watcher with short timeouts.
func (e *env) startWatcher() *watch.Watcher {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan *watch.Watcher, 1)
	done := make(chan error, 1)
	go func() {
		done <- e.a.watch(ctx, func(w *watch.Watcher) {
			w.Interval, w.Watchdog, w.PollTimeout = 10*time.Millisecond, 2*time.Second, time.Second
			w.RetryInterval, w.RetryMax = 20*time.Millisecond, 50*time.Millisecond
			if e.tune != nil {
				e.tune(w)
			}
			ready <- w
		})
	}()
	var w *watch.Watcher
	select {
	case w = <-ready:
	case err := <-done:
		e.t.Fatalf("watcher did not start: %v", err)
	}
	e.t.Cleanup(func() { cancel(); <-done })
	eventually(e.t, "watcher armed", func() bool { return w.Status().Armed() })
	return w
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", what)
}

func (e *env) fake(place string) *vaulttest.Fake {
	root, _ := e.p.layout.PlaceRoot(place)
	return e.p.vaults.Get(vault.Spec{Place: place, Root: root, Backend: "fake"})
}

func (e *env) state(place string) vault.State {
	st, _ := e.fake(place).State(context.Background())
	return st
}

var phraseRe = regexp.MustCompile(`[0-9A-Z]{4}(-[0-9A-Z]{4}){6}`)

// setup creates two keys in the key list and a vault with key-1 and a phrase.
func (e *env) setup() string {
	ctx := ctxT(e.t)
	e.p.auth.insert("dev1")
	e.must(e.a.KeyAdd(ctx, "key-1", false))
	e.p.auth.insert("dev2")
	e.must(e.a.KeyAdd(ctx, "key-2", false))
	e.p.auth.insert("dev1")
	e.must(e.a.Init(ctx, "sessions", "key-1"))
	if phraseRe.MatchString(e.out.String()) {
		e.t.Fatalf("init printed a phrase:\n%s", e.out)
	}
	phrase := testPhrase
	if e.state("sessions") != vault.StateClosed {
		e.t.Fatal("vault open after init")
	}
	return phrase
}

func TestFullFlow(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	phrase := e.setup()
	w := e.startWatcher()
	if e.p.r.count("lock") != 0 {
		t.Fatal("watcher start with closed vaults locked the screen")
	}

	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("vault not opened")
	}
	if got := w.Status().Registered; len(got) != 1 || got[0] != "sessions" {
		t.Fatalf("registration %v", got)
	}
	mnt := e.fake("sessions").MountPoint()
	settings := fmt.Sprintf(`{"format":1,"clients":[{"name":"c","exec":[%q]}],"ssh":{"control_dir":%q}}`, fk("c"), filepath.Join(mnt, "..", "cm"))
	e.must(os.WriteFile(vault.SettingsPath(mnt), []byte(settings), 0o600))

	// Second key: both inserted, key-1 unwraps M; key-1 is then removed and
	// the new slot is key-2. A resident credential has no ID to skip the
	// enrolled key by, so slot add waits until the new key is alone.
	e.p.auth.insert("dev1", "dev2")
	var once sync.Once
	e.p.auth.afterDiscover = func() { once.Do(func() { e.p.auth.insert("dev2") }) }
	e.must(e.a.Enroll(ctx, "sessions", "key-2", false))
	e.p.auth.afterDiscover = nil

	e.must(e.a.Close(ctx, "sessions"))
	if e.state("sessions") != vault.StateClosed {
		t.Fatal("place close did not close")
	}
	if e.p.r.count("lock") != 0 || e.p.r.count("run "+fk("ssh-add")) != 0 {
		t.Fatal("place close locked the screen or cleared the agent")
	}

	// Open with the second key.
	e.p.auth.insert("dev2")
	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("second key did not open")
	}

	// Key removed: everything closed, screen locked, agent cleared.
	e.p.pres.set(false)
	eventually(t, "close on removal", func() bool { return e.state("sessions") == vault.StateClosed })
	eventually(t, "screen locked", func() bool { return e.p.r.count("lock") == 1 })
	if e.p.r.count("run "+fk("ssh-add")+" -D") != 1 {
		t.Fatal("SSH agent not cleared")
	}
	if err := e.a.Open(ctx, "sessions", OpenOptions{}); !errors.Is(err, ErrNotArmed) {
		t.Fatalf("open without a key: %v", err)
	}

	// Phrase from a stdin pipe.
	e.p.pres.set(true)
	eventually(t, "watcher armed again", func() bool { return w.Status().Armed() })
	e.a.In = strings.NewReader(strings.ToLower(phrase) + "\n")
	e.must(e.a.Open(ctx, "sessions", OpenOptions{Phrase: true}))
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("phrase did not open")
	}
	e.must(e.a.Close(ctx, "all"))
	if e.state("sessions") != vault.StateClosed || e.p.r.count("lock") != 2 {
		t.Fatal("close all did not close or did not lock the screen")
	}

	// Slot removed: key-2 no longer opens.
	e.p.auth.insert("dev1")
	e.must(e.a.SlotRemove(ctx, "sessions", "key-2", false))
	e.p.auth.insert("dev2")
	if err := e.a.Open(ctx, "sessions", OpenOptions{}); !errors.Is(err, fido.ErrNoCredentials) {
		t.Fatalf("removed key: %v", err)
	}

	// Journal intact and free of secrets.
	data, err := os.ReadFile(e.p.layout.Journal())
	e.must(err)
	if _, err := journal.Verify(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bytes.ToUpper(data), []byte(strings.ReplaceAll(phrase, "-", "")[:8])) {
		t.Fatal("phrase in the journal")
	}
}

func TestJournalBeforeTouch(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	mem := &journal.Memory{}
	e.a.OpenJournal = func(string) (journal.Writer, error) { return mem, nil }
	checked := 0
	e.p.auth.before = func() {
		ev := mem.Events()
		if len(ev) == 0 || ev[len(ev)-1] != journal.OpenRequest {
			t.Errorf("key queried before the journal write: %v", ev)
		}
		checked++
	}
	e.p.auth.insert("dev1")
	e.must(e.a.Open(ctxT(t), "sessions", OpenOptions{}))
	if checked == 0 {
		t.Fatal("no assertion")
	}
	ev := mem.Events()
	if ev[len(ev)-1] != journal.OpenOK {
		t.Fatalf("journal %v", ev)
	}
}

func TestOpenFailClosed(t *testing.T) {
	cases := map[string]func(e *env){
		"journal write fails": func(e *env) {
			e.a.OpenJournal = func(string) (journal.Writer, error) {
				return &journal.Memory{Err: errors.New("disk full")}, nil
			}
		},
		"journal open fails": func(e *env) {
			e.a.OpenJournal = func(string) (journal.Writer, error) { return nil, errors.New("access denied") }
		},
		"no process hardening": func(e *env) { e.p.hardenErr = errors.New("prctl") },
		"no key":               func(e *env) { e.p.pres.set(false) },
		"no watcher":           nil,
	}
	for name, prep := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.setup()
			if prep != nil {
				e.startWatcher()
				prep(e)
				if !e.p.pres.present {
					time.Sleep(100 * time.Millisecond)
				}
			}
			calls := e.p.auth.calls
			if err := e.a.Open(ctxT(t), "sessions", OpenOptions{}); err == nil {
				t.Fatal("opened")
			}
			if e.p.auth.calls != calls {
				t.Fatal("key queried on refusal")
			}
			if e.state("sessions") != vault.StateClosed {
				t.Fatal("vault open")
			}
		})
	}
}

// The watcher reports armed but rejects registration: the vault is closed.
func TestOpenRegisterFailCloses(t *testing.T) {
	e := newEnv(t)
	e.setup()
	g, _ := e.p.IPC()
	srv := &ipc.Server{Path: e.p.layout.Socket(), Guard: g, Handler: ipc.HandlerFunc(func(_ context.Context, r ipc.Request) ipc.Response {
		if r.Op == ipc.OpRegister {
			return ipc.Response{Error: "refused"}
		}
		return ipc.Response{OK: true, Healthy: true, KeyPresent: true}
	})}
	e.must(srv.Listen())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)
	defer srv.Close()
	e.p.auth.insert("dev1")
	err := e.a.Open(ctxT(t), "sessions", OpenOptions{})
	if err == nil || !strings.Contains(err.Error(), "registration") {
		t.Fatalf("error %v", err)
	}
	if e.state("sessions") != vault.StateClosed {
		t.Fatal("vault left open")
	}
	calls := e.fake("sessions").Calls()
	if !contains(calls, "open") || !contains(calls, "close") {
		t.Fatalf("calls %v", calls)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestOpenTamperedHeader(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	root, _ := e.p.layout.PlaceRoot("sessions")
	hp := vault.Spec{Root: root}.HeaderPath()
	h, err := keyslot.ReadHeader(hp)
	e.must(err)
	h.Slots[1].Label = "forged"
	e.must(keyslot.WriteHeader(hp, h))
	e.p.auth.insert("dev1")
	before := len(e.fake("sessions").Calls())
	if err := e.a.Open(ctxT(t), "sessions", OpenOptions{}); !errors.Is(err, keyslot.ErrHeaderMAC) {
		t.Fatalf("modified header: %v", err)
	}
	if contains(e.fake("sessions").Calls()[before:], "open") {
		t.Fatal("mount with a modified header")
	}
}

func TestOpenWrongMountID(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.startWatcher()
	f := e.fake("sessions")
	// The container has a foreign vault label: the open is canceled after mount.
	ctx := context.Background()
	f.SetState(vault.StateClosed)
	e.p.auth.insert("dev1")
	f.OnClose = nil
	store := filepath.Join(filepath.Dir(f.MountPoint()), ".fake-store")
	e.must(os.WriteFile(filepath.Join(store, vault.IDFile), []byte("00\n"), 0o600))
	if err := e.a.Open(ctx, "sessions", OpenOptions{}); !errors.Is(err, vault.ErrIDMismatch) {
		t.Fatalf("foreign label: %v", err)
	}
	if e.state("sessions") != vault.StateClosed {
		t.Fatal("vault with a foreign label left open")
	}
}

func TestInitRefusesBadPhrase(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	e.must(e.a.KeyAdd(ctx, "key-1", false))
	calls := e.p.auth.calls
	bad := []byte(testPhrase)
	bad[0] ^= 1
	if bad[0] == '-' {
		bad[0] = 'A'
	}
	e.a.In = strings.NewReader(string(bad) + "\n")
	if err := e.a.Init(ctx, "sessions", "key-1"); err == nil {
		t.Fatal("a vault created with a mistyped phrase")
	}
	if e.p.auth.calls != calls {
		t.Fatal("the key was touched before the phrase was checked")
	}
	root, _ := e.p.layout.PlaceRoot("sessions")
	if _, err := os.Lstat(vault.Spec{Root: root}.HeaderPath()); err == nil {
		t.Fatal("header written after a refused init")
	}
}

func TestUnimplementedPlatformFailsClosed(t *testing.T) {
	a := &App{P: platform.Unimplemented{Name: "test"}, In: strings.NewReader(""), Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}
	ctx := ctxT(t)
	if err := a.Open(ctx, "sessions", OpenOptions{}); !errors.Is(err, platform.ErrNotImplemented) {
		t.Fatalf("open: %v", err)
	}
	if err := a.Close(ctx, ""); !errors.Is(err, platform.ErrNotImplemented) {
		t.Fatalf("close: %v", err)
	}
	if err := a.Watch(ctx); !errors.Is(err, platform.ErrNotImplemented) {
		t.Fatalf("watch: %v", err)
	}
}

func TestCheckLinks(t *testing.T) {
	d := t.TempDir()
	mnt := filepath.Join(d, "mnt")
	e := os.MkdirAll(filepath.Join(mnt, "c", "p"), 0o700)
	if e != nil {
		t.Fatal(e)
	}
	good := filepath.Join(d, "good")
	os.Symlink(filepath.Join(mnt, "c", "p"), good)
	plain := filepath.Join(d, "plain")
	os.Mkdir(plain, 0o700)
	elsewhere := filepath.Join(d, "elsewhere")
	os.Symlink(d, elsewhere)
	dangling := filepath.Join(d, "dangling")
	os.Symlink(filepath.Join(mnt, "c", "missing"), dangling)
	if err := CheckLinks(mnt, []config.Link{{Path: good, Target: "c/p"}}); err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string]config.Link{
		"directory instead of link": {Path: plain, Target: "c/p"},
		"link outside the vault":    {Path: elsewhere, Target: "c/p"},
		"no target":                 {Path: dangling, Target: "c/missing"},
	} {
		if err := CheckLinks(mnt, []config.Link{l}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func sameIDs(a, b []config.USBID) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Every command that queries the key passes the keys.json device list to the
// key backend; without a list it is the built-in default, never empty.
func TestAuthenticatorDeviceList(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.setup()
	if got := e.p.authIDs.get(); !sameIDs(got, config.DefaultUSBIDs) {
		t.Fatalf("default list: %v", got)
	}
	e.out.Reset()
	_ = e.a.Check(ctx, CheckOptions{})
	if !strings.Contains(e.out.String(), "device list: built-in default, USB IDs 5\n") {
		t.Fatalf("check output:\n%s", e.out)
	}

	l, _ := e.a.layout()
	keys, err := config.LoadKeyList(l.Keys())
	if err != nil {
		t.Fatal(err)
	}
	keys.Devices = []config.Device{{Vendor: "20a0", Product: "42b1", Name: "other vendor"}}
	e.must(config.SaveKeyList(l.Keys(), keys))
	custom := []config.USBID{{VID: 0x20a0, PID: 0x42b1}}

	e.p.authIDs.last = nil
	e.out.Reset()
	_ = e.a.Check(ctx, CheckOptions{})
	if got := e.p.authIDs.get(); !sameIDs(got, custom) {
		t.Fatalf("check: %v", got)
	}
	if !strings.Contains(e.out.String(), "OK      device list: keys.json, USB IDs 1\n") {
		t.Fatalf("check output:\n%s", e.out)
	}
	w := e.startWatcher()
	if !sameIDs(w.IDs, custom) {
		t.Fatalf("watcher: %v", w.IDs)
	}
	e.p.authIDs.last = nil
	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	if got := e.p.authIDs.get(); !sameIDs(got, custom) {
		t.Fatalf("open: %v", got)
	}
}

func TestCheckTouchFingerprint(t *testing.T) {
	e := newEnv(t)
	e.setup()
	e.out.Reset()
	e.p.auth.insert("dev1")
	err := e.a.Check(ctxT(t), CheckOptions{Touch: true, Key: "key-1"})
	// The fake vault backend has no Probe and there is no watcher: items fail.
	if err == nil {
		t.Fatal("check without a watcher passed")
	}
	m := regexp.MustCompile(`digest ([0-9a-f]{12})`).FindStringSubmatch(e.out.String())
	if m == nil {
		t.Fatalf("no digest:\n%s", e.out)
	}
	e.out.Reset()
	_ = e.a.Check(ctxT(t), CheckOptions{Touch: true, Key: "key-1"})
	if !strings.Contains(e.out.String(), m[1]) {
		t.Fatal("digest not reproducible")
	}
}

// The watcher service and the session see different XDG_DATA_HOME: the open
// command opens a place that is not in the watcher layout. Registration
// refuses and open closes the vault: otherwise key removal would not close
// it.
func TestRegisterForeignLayoutRefused(t *testing.T) {
	e := newEnv(t)
	e.setup()
	// The watcher uses the same platform with a different places directory.
	p2 := *e.p
	p2.layout.Data = filepath.Join(filepath.Dir(e.p.layout.Data), "data-service")
	a2 := *e.a
	a2.P = &p2
	a2.Err = &bytes.Buffer{}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan *watch.Watcher, 1)
	done := make(chan error, 1)
	go func() {
		done <- a2.watch(ctx, func(w *watch.Watcher) {
			w.Interval, w.Watchdog, w.PollTimeout = 10*time.Millisecond, 2*time.Second, time.Second
			ready <- w
		})
	}()
	var w *watch.Watcher
	select {
	case w = <-ready:
	case err := <-done:
		t.Fatalf("watcher did not start: %v", err)
	}
	defer func() { cancel(); <-done }()
	eventually(t, "watcher armed", func() bool { return w.Status().Armed() })

	e.p.auth.insert("dev1")
	err := e.a.Open(ctxT(t), "sessions", OpenOptions{})
	if err == nil || !strings.Contains(err.Error(), "watcher cannot see this vault") {
		t.Fatalf("error %v", err)
	}
	if e.state("sessions") != vault.StateClosed {
		t.Fatal("vault left open")
	}
	if len(w.Status().Registered) != 0 {
		t.Fatalf("registration %v", w.Status().Registered)
	}
}

// Registration without a root, with a foreign vault_id or of a closed vault is refused.
func TestRegisterChecks(t *testing.T) {
	e := newEnv(t)
	e.setup()
	w := e.startWatcher()
	root, _ := e.p.layout.PlaceRoot("sessions")
	h, err := keyslot.ReadHeader(vault.Spec{Root: root}.HeaderPath())
	e.must(err)
	wc, err := e.a.watcher(e.p.layout)
	e.must(err)
	ctx := ctxT(t)
	id := fmt.Sprintf("%x", h.VaultID)
	for name, req := range map[string]ipc.Request{
		"no root":      {Op: ipc.OpRegister, Place: "sessions", VaultID: id},
		"foreign root": {Op: ipc.OpRegister, Place: "sessions", Root: filepath.Join(root, "x"), VaultID: id},
		"foreign id":   {Op: ipc.OpRegister, Place: "sessions", Root: root, VaultID: strings.Repeat("0", len(id))},
		"vault closed": {Op: ipc.OpRegister, Place: "sessions", Root: root, VaultID: id},
		"no place":     {Op: ipc.OpRegister, Place: "other", Root: root, VaultID: id},
		"invalid name": {Op: ipc.OpRegister, Place: "all", Root: root, VaultID: id},
	} {
		if _, err := wc.Call(ctx, req); err == nil {
			t.Errorf("%s: registration accepted", name)
		}
	}
	if len(w.Status().Registered) != 0 {
		t.Fatalf("registration %v", w.Status().Registered)
	}
	e.p.auth.insert("dev1")
	e.must(e.a.Open(ctx, "sessions", OpenOptions{}))
	if got := w.Status().Registered; len(got) != 1 {
		t.Fatalf("registration of an open vault: %v", got)
	}
}

// The vault did not close on key removal: the watcher marks FAILED and
// retries the close while the key is absent; once the vault is released, it
// is closed.
func TestWatcherRetriesStuckVault(t *testing.T) {
	e := newEnv(t)
	e.setup()
	w := e.startWatcher()
	e.p.auth.insert("dev1")
	e.must(e.a.Open(ctxT(t), "sessions", OpenOptions{}))
	f := e.fake("sessions")
	f.SetStuck(true)
	e.p.pres.set(false)
	eventually(t, "close not confirmed", func() bool { return w.Status().CloseFailed })
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("fake vault must stay open")
	}
	f.SetStuck(false)
	eventually(t, "retry closed the vault", func() bool { return e.state("sessions") == vault.StateClosed })
	eventually(t, "FAILED cleared", func() bool { return !w.Status().CloseFailed })
}
