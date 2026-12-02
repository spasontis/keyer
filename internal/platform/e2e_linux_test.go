//go:build linux

package platform_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/spasontis/keyer/internal/testutil"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/app"
	"github.com/spasontis/keyer/internal/closer"
	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/platform"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/watch"
)

// Full path on the Linux parts: XDG directories, process hardening, the
// socket with SO_PEERCRED, /proc processes with signals via pidfd, the
// gocryptfs backend and ExecRunner are real. Fakes: the key (in process),
// the key poll, the screen lock, the gocryptfs, fusermount3, ssh and
// ssh-add programs (shell scripts in a temp directory). The real key,
// session, SSH agent and mounts are not touched.

// e2eGocryptfs: "mounting" is a line in a fake mountinfo plus moving the
// contents from the store to the mount point; unmounting moves them back.
// The password is checked against the SHA-256 written at -init.
const e2eGocryptfs = `#!/bin/sh
echo "gocryptfs $*" >> "$D/log"
case "$1" in
-version) echo "gocryptfs v2.4.0"; exit 0 ;;
-init) read -r p; printf %s "$p" | sha256sum > "$3/gocryptfs.conf"; mkdir -p "$3/store"; exit 0 ;;
-q)
	read -r p
	[ "$(printf %s "$p" | sha256sum)" = "$(cat "$2/gocryptfs.conf")" ] || { echo "Password incorrect." >&2; exit 12; }
	[ "$(stat -c %a "$3")" = 700 ] || { echo "mount point mode" >&2; exit 20; }
	find "$2/store" -mindepth 1 -maxdepth 1 -exec mv {} "$3"/ \;
	echo "200 1 0:77 / $3 rw,nosuid,nodev - fuse.gocryptfs $2 rw" >> "$D/mountinfo"
	exit 0 ;;
esac
exit 2
`

const e2eFusermount = `#!/bin/sh
echo "fusermount3 $*" >> "$D/log"
if [ "$2" = "-z" ]; then mnt="$3"; else mnt="$2"; fi
line=$(grep " $mnt " "$D/mountinfo") || { echo "not mounted" >&2; exit 1; }
cipher=$(echo "$line" | sed 's/.* - fuse.gocryptfs \([^ ]*\) .*/\1/')
find "$mnt" -mindepth 1 -maxdepth 1 -exec mv {} "$cipher/store"/ \;
grep -v " $mnt " "$D/mountinfo" > "$D/mi.tmp"; mv "$D/mi.tmp" "$D/mountinfo"
`

const e2eLog = `#!/bin/sh
echo "$(basename "$0") $*" >> "$D/log"
`

type e2eAuth struct {
	mu    sync.Mutex
	creds map[string]bool
	uid   []byte // user ID of the resident credential; nil means none
	n     int
}

func (a *e2eAuth) Name() string { return "e2e" }
func (a *e2eAuth) Devices(context.Context) ([]fido.Device, error) {
	return []fido.Device{{Path: "/dev/hidraw-e2e", VID: 0x1050, PID: 0x0406}}, nil
}
func (a *e2eAuth) HMACSecret(_ context.Context, req fido.AssertRequest) (*secret.Buffer, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.creds[string(req.CredID)] {
		return nil, fido.ErrNoCredentials
	}
	m := hmac.New(sha256.New, []byte("device e2e"))
	m.Write(req.CredID)
	m.Write(req.Salt[:])
	return secret.Take(m.Sum(nil)), nil
}
func (a *e2eAuth) Discover(_ context.Context, req fido.DiscoverRequest) (fido.Discovered, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.uid == nil {
		return fido.Discovered{}, fido.ErrNoCredentials
	}
	m := hmac.New(sha256.New, []byte("device e2e"))
	m.Write(a.uid)
	m.Write(req.Salt[:])
	return fido.Discovered{UserID: append([]byte(nil), a.uid...), HMAC: secret.Take(m.Sum(nil))}, nil
}
func (a *e2eAuth) MakeCredential(_ context.Context, req fido.CredentialRequest) (fido.Credential, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if req.Resident {
		a.uid = append([]byte(nil), req.UserID...)
		return fido.Credential{ID: []byte("rk-e2e")}, nil
	}
	a.n++
	id := fmt.Sprintf("cred-e2e-%d", a.n)
	if a.creds == nil {
		a.creds = map[string]bool{}
	}
	a.creds[id] = true
	return fido.Credential{ID: []byte(id)}, nil
}

type e2ePresence struct {
	mu      sync.Mutex
	present bool
}

func (p *e2ePresence) set(v bool) { p.mu.Lock(); p.present = v; p.mu.Unlock() }
func (p *e2ePresence) Present(context.Context, []config.USBID) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.present, nil
}

type e2eLocker struct {
	mu sync.Mutex
	n  int
}

func (l *e2eLocker) Lock(context.Context) error { l.mu.Lock(); l.n++; l.mu.Unlock(); return nil }
func (l *e2eLocker) count() int                 { l.mu.Lock(); defer l.mu.Unlock(); return l.n }

type e2ePlatform struct {
	platform.Platform
	d     string
	auth  *e2eAuth
	pres  *e2ePresence
	lock  *e2eLocker
	tools closer.Tools
}

func (p *e2ePlatform) Authenticator([]config.USBID) (fido.Authenticator, error) { return p.auth, nil }
func (p *e2ePlatform) Presence() (watch.Presence, error)                        { return p.pres, nil }
func (p *e2ePlatform) Notifier() (watch.Notifier, error)                        { return nil, nil }
func (p *e2ePlatform) Locker() (closer.Locker, error)                           { return p.lock, nil }
func (p *e2ePlatform) Tools() closer.Tools                                      { return p.tools }
func (p *e2ePlatform) Vault(spec vault.Spec) (vault.Vault, error) {
	g, err := vault.NewGocryptfs(spec, vault.GocryptfsTools{
		Gocryptfs: filepath.Join(p.d, "gocryptfs"), Fusermount: filepath.Join(p.d, "fusermount3"),
	})
	if err != nil {
		return nil, err
	}
	g.MountInfo = filepath.Join(p.d, "mountinfo")
	return g, nil
}

func writeScript(t *testing.T, d, name, body string) string {
	t.Helper()
	p := filepath.Join(d, name)
	body = strings.Replace(body, "#!/bin/sh\n", fmt.Sprintf("#!/bin/sh\nD=%q\n", d), 1)
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func copySleep(t *testing.T, dst string) {
	t.Helper()
	testutil.Sleeper(t, dst)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("did not happen: %s", what)
}

// newPhrase issues a recovery phrase for a test vault: init reads it.
func newPhrase(t *testing.T) string {
	t.Helper()
	text, e, err := keyslot.NewPhrase()
	if err != nil {
		t.Fatal(err)
	}
	defer text.Destroy()
	defer e.Destroy()
	return string(text.Bytes())
}

func TestLinuxFullPath(t *testing.T) {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(d, os.TempDir()+"/") {
		t.Fatalf("outside the temp directory: %s", d)
	}
	t.Setenv("HOME", d)
	t.Setenv("XDG_DATA_HOME", filepath.Join(d, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(d, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(d, "config"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(d, "run"))
	t.Setenv("NOTIFY_SOCKET", "")
	if err := os.Mkdir(filepath.Join(d, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeScript(t, d, "gocryptfs", e2eGocryptfs)
	writeScript(t, d, "fusermount3", e2eFusermount)
	os.WriteFile(filepath.Join(d, "mountinfo"), []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), 0o600)
	p := &e2ePlatform{
		Platform: platform.Current(), d: d,
		auth: &e2eAuth{}, pres: &e2ePresence{present: true}, lock: &e2eLocker{},
		tools: closer.Tools{SSH: writeScript(t, d, "ssh", e2eLog), SSHAdd: writeScript(t, d, "ssh-add", e2eLog)},
	}
	var out, errb bytes.Buffer
	a := &app.App{P: p, In: strings.NewReader(""), Out: &out, Err: &errb, Terminal: func(any) bool { return true }}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%v\nstderr:\n%s", err, errb.String())
		}
	}

	must(a.KeyAdd(ctx, "key-1", false))
	phrase := newPhrase(t)
	a.In = strings.NewReader(phrase + "\n")
	must(a.Init(ctx, "sessions", "key-1"))
	l, err := p.Layout()
	must(err)
	v, err := p.Vault(vault.Spec{Place: "sessions", Root: filepath.Join(l.Data, "sessions"), Backend: vault.BackendGocryptfs})
	must(err)
	state := func() vault.State { st, _ := v.State(context.Background()); return st }
	if state() != vault.StateClosed {
		t.Fatal("vault not locked after init")
	}

	wctx, wcancel := context.WithCancel(ctx)
	watchDone := make(chan error, 1)
	go func() { watchDone <- a.Watch(wctx) }()
	cl := &ipc.Client{Path: l.Socket(), Guard: ipc.NewPeerGuard()}
	eventually(t, "watcher armed", func() bool {
		r, err := cl.Call(ctx, ipc.Request{Op: ipc.OpPing})
		return err == nil && r.Healthy && r.KeyPresent
	})
	if p.lock.count() != 0 {
		t.Fatal("start with closed vaults locked the screen")
	}

	must(a.Open(ctx, "sessions", app.OpenOptions{}))
	if state() != vault.StateOpen {
		t.Fatal("vault not open")
	}
	mnt := v.MountPoint()
	// Settings and the client profile are inside the vault, the client link
	// is outside.
	clientExe := filepath.Join(d, "client")
	copySleep(t, clientExe)
	link := filepath.Join(d, "client-profile")
	must(os.MkdirAll(filepath.Join(mnt, "client", "profile"), 0o700))
	must(os.Symlink(filepath.Join(mnt, "client", "profile"), link))
	cm := filepath.Join(d, "cm")
	must(os.Mkdir(cm, 0o700))
	ln, err := net.Listen("unix", filepath.Join(cm, "master"))
	must(err)
	defer ln.Close()
	s, _ := json.Marshal(config.Settings{
		Format:  config.SettingsFormat,
		Clients: []config.Client{{Name: "client", Exec: []string{clientExe, "30"}, Links: []config.Link{{Path: link, Target: "client/profile"}}}},
		SSH:     config.SSH{ControlDir: cm},
	})
	must(os.WriteFile(vault.SettingsPath(mnt), s, 0o600))

	must(a.Run(ctx, "client", nil))
	procs := closer.NewProcFS()
	var running []closer.Proc
	eventually(t, "client started", func() bool {
		running, _ = procs.Find(ctx, []string{clientExe})
		return len(running) == 1
	})

	// Key removal: client terminated, vault locked, SSH closed, screen locked.
	p.pres.set(false)
	eventually(t, "vault locked after removal", func() bool { return state() == vault.StateClosed })
	eventually(t, "screen locked", func() bool { return p.lock.count() >= 1 })
	if procs.Alive(running[0]) {
		t.Fatal("client alive after removal")
	}
	if fi, err := os.Lstat(mnt); err != nil || fi.Mode().Perm() != 0o500 {
		t.Fatalf("closed mount point: %v %v", fi, err)
	}
	if _, err := os.Stat(link); err == nil {
		t.Fatal("client link is not dangling while the vault is closed")
	}
	logb, _ := os.ReadFile(filepath.Join(d, "log"))
	for _, want := range []string{"fusermount3 -u " + mnt, "ssh -O exit -S " + filepath.Join(cm, "master") + " x", "ssh-add -D"} {
		if !strings.Contains(string(logb), want) {
			t.Fatalf("no call %q:\n%s", want, logb)
		}
	}
	if err := a.Run(ctx, "client", nil); err == nil {
		t.Fatal("client started from a closed vault")
	}
	if err := a.Open(ctx, "sessions", app.OpenOptions{}); err == nil {
		t.Fatal("open without the key")
	}

	// The key is back: open with the recovery phrase, then close all.
	p.pres.set(true)
	eventually(t, "key visible", func() bool {
		r, err := cl.Call(ctx, ipc.Request{Op: ipc.OpPing})
		return err == nil && r.KeyPresent
	})
	a.In = strings.NewReader(phrase + "\n")
	must(a.Open(ctx, "sessions", app.OpenOptions{Phrase: true}))
	if state() != vault.StateOpen {
		t.Fatal("phrase did not open the vault")
	}
	if _, err := os.Lstat(filepath.Join(mnt, vault.IDFile)); err != nil {
		t.Fatalf("no vault label after opening with the phrase: %v", err)
	}
	before := p.lock.count()
	must(a.Close(ctx, "all"))
	if state() != vault.StateClosed || p.lock.count() != before+1 {
		t.Fatalf("close all: %v, screen locks %d", state(), p.lock.count()-before)
	}

	wcancel()
	select {
	case <-watchDone:
	case <-time.After(10 * time.Second):
		t.Fatal("watcher did not stop")
	}
	jf, err := os.Open(l.Journal())
	must(err)
	defer jf.Close()
	if _, err := journal.Verify(jf); err != nil {
		t.Fatalf("journal chain: %v", err)
	}
	jb, _ := os.ReadFile(l.Journal())
	if bytes.Contains(jb, []byte(phrase)) {
		t.Fatal("phrase in the journal")
	}
}
