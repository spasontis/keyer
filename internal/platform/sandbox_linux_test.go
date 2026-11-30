//go:build linux

package platform_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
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
	"github.com/spasontis/keyer/internal/platform"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/watch"
)

// Close sandbox on the Linux parts. Temporary HOME and XDG directories;
// clients, the service and the holder are copies of sleep in a temp
// directory; the vault uses fake gocryptfs and fusermount3 with a fake
// mountinfo; the key, the key poll and the screen lock run in the test
// process. The real key, session, SSH agent, profiles and mounts are not
// touched.
//
// Checked:
//   - close order: clients, service, holder, vault, SSH, screen;
//   - SIGTERM, then SIGKILL after 3 s to a process that ignores SIGTERM;
//   - FAILED counts as LOCKED: poll failure, events error, watcher stop,
//     no watcher, journal not writable;
//   - the journal entry is written before the key is queried;
//   - no secrets in the journal or in child process arguments and
//     environment.

// sbGocryptfs is a fake gocryptfs as in e2eGocryptfs, plus a snapshot of
// the process arguments and environment and a record of the password seen:
// leaks are searched for by it.
const sbGocryptfs = `#!/bin/sh
echo "$(date +%s%N) gocryptfs $*" >> "$D/log"
tr '\0' '\n' < /proc/$$/cmdline >> "$D/procdump"
tr '\0' '\n' < /proc/$$/environ >> "$D/procdump"
case "$1" in
-version) echo "gocryptfs v2.4.0"; exit 0 ;;
-init) read -r p; printf '%s\n' "$p" >> "$D/seen-pw"; printf %s "$p" | sha256sum > "$3/gocryptfs.conf"; mkdir -p "$3/store"; exit 0 ;;
-q)
	read -r p
	printf '%s\n' "$p" >> "$D/seen-pw"
	[ "$(printf %s "$p" | sha256sum)" = "$(cat "$2/gocryptfs.conf")" ] || { echo "Password incorrect." >&2; exit 12; }
	[ "$(stat -c %a "$3")" = 700 ] || { echo "mount point mode" >&2; exit 20; }
	find "$2/store" -mindepth 1 -maxdepth 1 -exec mv {} "$3"/ \;
	echo "200 1 0:77 / $3 rw,nosuid,nodev - fuse.gocryptfs $2 rw" >> "$D/mountinfo"
	exit 0 ;;
esac
exit 2
`

// sbFusermount: graceful unmount fails while the holder is alive (pid in
// $D/holder-pid, a zombie counts as dead), so close reaches the holders
// step.
const sbFusermount = `#!/bin/sh
echo "$(date +%s%N) fusermount3 $*" >> "$D/log"
tr '\0' '\n' < /proc/$$/cmdline >> "$D/procdump"
tr '\0' '\n' < /proc/$$/environ >> "$D/procdump"
if [ "$2" = "-z" ]; then mnt="$3"; else mnt="$2"; fi
if [ "$2" != "-z" ] && [ -s "$D/holder-pid" ]; then
	st=$(sed 's/.*) //' "/proc/$(cat "$D/holder-pid")/stat" 2>/dev/null | cut -c1)
	if [ -n "$st" ] && [ "$st" != Z ]; then
		echo "fusermount3: failed to unmount $mnt: Device or resource busy" >&2
		exit 1
	fi
fi
line=$(grep " $mnt " "$D/mountinfo") || { echo "not mounted" >&2; exit 1; }
cipher=$(echo "$line" | sed 's/.* - fuse.gocryptfs \([^ ]*\) .*/\1/')
find "$mnt" -mindepth 1 -maxdepth 1 -exec mv {} "$cipher/store"/ \;
grep -v " $mnt " "$D/mountinfo" > "$D/mi.tmp"; mv "$D/mi.tmp" "$D/mountinfo"
`

const sbLog = `#!/bin/sh
echo "$(date +%s%N) $(basename "$0") $*" >> "$D/log"
tr '\0' '\n' < /proc/$$/cmdline >> "$D/procdump"
tr '\0' '\n' < /proc/$$/environ >> "$D/procdump"
`

// sbAuth is a fake key. Before returning output it checks that the request
// is already in the journal; outputs are kept for the leak search.
type sbAuth struct {
	e2eAuth
	journalPath string
	mu          sync.Mutex
	calls       int
	outs        [][]byte
	unlogged    []string
}

func (a *sbAuth) logged() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	n := a.calls
	b, _ := os.ReadFile(a.journalPath)
	logged := 0
	for _, ev := range []string{journal.OpenRequest, journal.CheckRequest, journal.GPGRequest} {
		logged += bytes.Count(b, []byte(`"event":"`+ev+`"`))
	}
	if logged < n {
		a.unlogged = append(a.unlogged, fmt.Sprintf("request %d: journal entries %d", n, logged))
	}
}

func (a *sbAuth) keep(out *secret.Buffer) {
	a.mu.Lock()
	a.outs = append(a.outs, append([]byte(nil), out.Bytes()...))
	a.mu.Unlock()
}

func (a *sbAuth) HMACSecret(ctx context.Context, req fido.AssertRequest) (*secret.Buffer, error) {
	a.logged()
	out, err := a.e2eAuth.HMACSecret(ctx, req)
	if err == nil {
		a.keep(out)
	}
	return out, err
}

func (a *sbAuth) Discover(ctx context.Context, req fido.DiscoverRequest) (fido.Discovered, error) {
	a.logged()
	d, err := a.e2eAuth.Discover(ctx, req)
	if err == nil {
		a.keep(d.HMAC)
	}
	return d, err
}

type sbPresence struct {
	mu      sync.Mutex
	present bool
	err     error
}

func (p *sbPresence) set(v bool, err error) { p.mu.Lock(); p.present, p.err = v, err; p.mu.Unlock() }
func (p *sbPresence) Present(context.Context, []config.USBID) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.present, p.err
}

// sbNotifier provides device events; fail ends Run with an error.
type sbNotifier struct{ fail chan error }

func (n *sbNotifier) Run(ctx context.Context, _ []config.USBID, _ chan<- watch.Event) error {
	select {
	case <-ctx.Done():
		return nil
	case err := <-n.fail:
		return err
	}
}

type sbLocker struct {
	mu    sync.Mutex
	times []int64
}

func (l *sbLocker) Lock(context.Context) error {
	l.mu.Lock()
	l.times = append(l.times, time.Now().UnixNano())
	l.mu.Unlock()
	return nil
}

func (l *sbLocker) count() int { l.mu.Lock(); defer l.mu.Unlock(); return len(l.times) }
func (l *sbLocker) last() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.times[len(l.times)-1]
}

type sbPlatform struct {
	platform.Platform
	d     string
	auth  *sbAuth
	pres  *sbPresence
	notif *sbNotifier
	lock  *sbLocker
	tools closer.Tools
}

func (p *sbPlatform) Authenticator([]config.USBID) (fido.Authenticator, error) { return p.auth, nil }
func (p *sbPlatform) Presence() (watch.Presence, error)                        { return p.pres, nil }
func (p *sbPlatform) Notifier() (watch.Notifier, error)                        { return p.notif, nil }
func (p *sbPlatform) Pinger() (watch.Pinger, error)                            { return nil, nil }
func (p *sbPlatform) Locker() (closer.Locker, error)                           { return p.lock, nil }
func (p *sbPlatform) Tools() closer.Tools                                      { return p.tools }
func (p *sbPlatform) Vault(spec vault.Spec) (vault.Vault, error) {
	g, err := vault.NewGocryptfs(spec, vault.GocryptfsTools{
		Gocryptfs: filepath.Join(p.d, "gocryptfs"), Fusermount: filepath.Join(p.d, "fusermount3"),
	})
	if err != nil {
		return nil, err
	}
	g.MountInfo = filepath.Join(p.d, "mountinfo")
	return g, nil
}

// deathWatch records process death times by polling every 10 ms.
type deathWatch struct {
	mu   sync.Mutex
	died map[string]int64
}

func (w *deathWatch) watch(ctx context.Context, procs closer.Procs, name string, p closer.Proc) {
	go func() {
		for ctx.Err() == nil {
			if !procs.Alive(p) {
				w.mu.Lock()
				w.died[name] = time.Now().UnixNano()
				w.mu.Unlock()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
}

func (w *deathWatch) at(name string) (int64, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, ok := w.died[name]
	return t, ok
}

// logTime returns the time of the first call log line after after that
// starts with prefix.
func logTime(t *testing.T, d, prefix string, after int64) int64 {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(d, "log"))
	for _, line := range strings.Split(string(b), "\n") {
		ts, rest, ok := strings.Cut(line, " ")
		if ok && strings.HasPrefix(rest, prefix) {
			n, err := strconv.ParseInt(ts, 10, 64)
			if err == nil && n >= after {
				return n
			}
		}
	}
	t.Fatalf("no call %q:\n%s", prefix, b)
	return 0
}

// startProc starts a program and reaps its exit code so zombies do not
// accumulate. ignoreTerm starts it via sh -c with SIGTERM ignored.
func startProc(t *testing.T, dir string, argv []string, ignoreTerm bool) *exec.Cmd {
	t.Helper()
	var cmd *exec.Cmd
	if ignoreTerm {
		cmd = exec.Command("/bin/sh", "-c", `trap '' TERM; KEYER_SLEEPER_IGNORE_TERM=1 exec "$0" "$@"`, argv[0], argv[1])
	} else {
		cmd = exec.Command(argv[0], argv[1:]...)
	}
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd
}

func findOne(t *testing.T, ctx context.Context, procs closer.Procs, exe string) closer.Proc {
	t.Helper()
	var got []closer.Proc
	eventually(t, "process "+filepath.Base(exe), func() bool {
		got, _ = procs.Find(ctx, []string{exe})
		return len(got) == 1
	})
	return got[0]
}

func TestLinuxSandboxClose(t *testing.T) {
	if testing.Short() {
		t.Skip("the sandbox takes several seconds")
	}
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
	writeScript(t, d, "gocryptfs", sbGocryptfs)
	writeScript(t, d, "fusermount3", sbFusermount)
	if err := os.WriteFile(filepath.Join(d, "mountinfo"), []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := platform.Current()
	l, err := base.Layout()
	if err != nil {
		t.Fatal(err)
	}
	p := &sbPlatform{
		Platform: base, d: d,
		auth:  &sbAuth{journalPath: l.Journal()},
		pres:  &sbPresence{present: true},
		notif: &sbNotifier{fail: make(chan error, 1)},
		lock:  &sbLocker{},
		tools: closer.Tools{SSH: writeScript(t, d, "ssh", sbLog), SSHAdd: writeScript(t, d, "ssh-add", sbLog)},
	}
	var out, errb bytes.Buffer
	a := &app.App{P: p, In: strings.NewReader(""), Out: &out, Err: &errb, Terminal: func(any) bool { return true }}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%v\nstderr:\n%s", err, errb.String())
		}
	}

	must(a.KeyAdd(ctx, "key-1", false))
	must(a.Init(ctx, "sessions", "key-1"))
	phrase := phraseRe.FindString(out.String())
	if phrase == "" {
		t.Fatalf("phrase not printed: %s", out.String())
	}
	v, err := p.Vault(vault.Spec{Place: "sessions", Root: filepath.Join(l.Data, "sessions"), Backend: vault.BackendGocryptfs})
	must(err)
	state := func() vault.State { st, _ := v.State(context.Background()); return st }
	mnt := v.MountPoint()
	cl := &ipc.Client{Path: l.Socket(), Guard: ipc.NewPeerGuard()}

	// Without the watcher there is no open, the vault stays locked.
	if err := a.Open(ctx, "sessions", app.OpenOptions{}); !errors.Is(err, ipc.ErrNoWatcher) {
		t.Fatalf("open without the watcher: %v", err)
	}
	if state() != vault.StateClosed {
		t.Fatal("vault not locked after refusal without the watcher")
	}

	startWatch := func() (context.CancelFunc, chan error) {
		wctx, wcancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- a.Watch(wctx) }()
		eventually(t, "watcher armed", func() bool {
			r, err := cl.Call(ctx, ipc.Request{Op: ipc.OpPing})
			return err == nil && r.Healthy && r.KeyPresent
		})
		return wcancel, done
	}
	waitStop := func(done chan error) error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-time.After(30 * time.Second):
			t.Fatal("watcher did not stop")
			return nil
		}
	}
	openVault := func() {
		t.Helper()
		must(a.Open(ctx, "sessions", app.OpenOptions{}))
		if state() != vault.StateOpen {
			t.Fatal("vault not open")
		}
	}

	// Programs: a client, a client that ignores SIGTERM, a service, a holder.
	exe := func(name string) string {
		pth := filepath.Join(d, "bin", name)
		must(os.MkdirAll(filepath.Dir(pth), 0o700))
		copySleep(t, pth)
		return pth
	}
	client, stubborn, service, holder := exe("client"), exe("stubborn"), exe("service"), exe("holder")
	svcStop := writeScript(t, d, "svc-stop", sbLog)

	wcancel, wdone := startWatch()
	openVault()
	must(os.MkdirAll(filepath.Join(mnt, "client", "profile"), 0o700))
	link := filepath.Join(d, "client-profile")
	must(os.Symlink(filepath.Join(mnt, "client", "profile"), link))
	cm := filepath.Join(d, "cm")
	must(os.Mkdir(cm, 0o700))
	ln, err := net.Listen("unix", filepath.Join(cm, "master"))
	must(err)
	defer ln.Close()
	s, _ := json.Marshal(config.Settings{
		Format: config.SettingsFormat,
		Clients: []config.Client{
			{Name: "client", Exec: []string{client, "60"}, Links: []config.Link{{Path: link, Target: "client/profile"}}},
			{Name: "stubborn", Exec: []string{stubborn, "60"}},
		},
		Services: []config.Service{{Name: "service", Stop: []string{svcStop, "--stop"}, Match: []string{service}}},
		SSH:      config.SSH{ControlDir: cm},
	})
	must(os.WriteFile(vault.SettingsPath(mnt), s, 0o600))

	must(a.Run(ctx, "client", nil))
	startProc(t, d, []string{stubborn, "60"}, true)
	startProc(t, d, []string{service, "60"}, false)
	holderCmd := startProc(t, filepath.Join(mnt, "client"), []string{holder, "60"}, false)
	must(os.WriteFile(filepath.Join(d, "holder-pid"), []byte(strconv.Itoa(holderCmd.Process.Pid)), 0o600))

	procs := closer.NewProcFS()
	dw := &deathWatch{died: map[string]int64{}}
	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	clientP := findOne(t, ctx, procs, client)
	// Environment and arguments of the client started by keyer run go to the
	// leak search.
	for _, f := range []string{"cmdline", "environ"} {
		b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/%s", clientP.PID, f))
		f, _ := os.OpenFile(filepath.Join(d, "procdump"), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		f.Write(bytes.ReplaceAll(b, []byte{0}, []byte{'\n'}))
		f.Close()
	}
	for name, pth := range map[string]string{"client": client, "stubborn": stubborn, "service": service, "holder": holder} {
		dw.watch(pctx, procs, name, findOne(t, ctx, procs, pth))
	}

	// 1. Key removal.
	locksBefore := p.lock.count()
	start := time.Now().UnixNano()
	p.pres.set(false, nil)
	eventually(t, "screen locked after removal", func() bool { return p.lock.count() > locksBefore })
	if state() != vault.StateClosed {
		t.Fatal("vault not locked after removal")
	}
	if fi, err := os.Lstat(mnt); err != nil || fi.Mode().Perm() != 0o500 {
		t.Fatalf("closed mount point: %v %v", fi, err)
	}
	if _, err := os.Stat(link); err == nil {
		t.Fatal("client link is not dangling")
	}
	times := map[string]int64{}
	for _, n := range []string{"client", "stubborn", "service", "holder"} {
		tt, ok := dw.at(n)
		if !ok {
			t.Fatalf("%s alive after close", n)
		}
		times[n] = tt
	}
	times["svc-stop"] = logTime(t, d, "svc-stop --stop", start)
	times["umount-busy"] = logTime(t, d, "fusermount3 -u "+mnt, start)
	times["ssh"] = logTime(t, d, "ssh -O exit -S "+filepath.Join(cm, "master"), start)
	times["ssh-add"] = logTime(t, d, "ssh-add -D", start)
	times["lock"] = p.lock.last()

	// SIGTERM: the client exits at once; the stubborn one gets SIGKILL after 3 s.
	ms := func(n string) float64 { return float64(times[n]-start) / 1e6 }
	if ms("client") > 2500 {
		t.Errorf("client terminated after %.0f ms, expected immediately on SIGTERM", ms("client"))
	}
	// The delay is counted from SIGTERM, which the client and the stubborn
	// process receive together.
	if g := ms("stubborn") - ms("client"); g < 2900 || g > 4500 {
		t.Errorf("stubborn terminated %.0f ms after the client, expected about 3000 (SIGKILL after the delay)", g)
	}
	order := []string{"stubborn", "svc-stop", "service", "umount-busy", "holder", "ssh", "ssh-add", "lock"}
	// Process death is seen by a 10 ms poll, so its timestamp can lag the
	// next step by tens of milliseconds.
	observed := map[string]bool{"client": true, "stubborn": true, "service": true, "holder": true}
	for i := 1; i < len(order); i++ {
		slack := int64(0)
		if observed[order[i-1]] {
			slack = int64(50 * time.Millisecond)
		}
		if times[order[i-1]] > times[order[i]]+slack {
			keys := make([]string, 0, len(times))
			for k := range times {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return times[keys[i]] < times[keys[j]] })
			var sb strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&sb, "%8.0f ms %s\n", ms(k), k)
			}
			t.Fatalf("order violated: %s before %s\n%s", order[i], order[i-1], sb.String())
		}
	}
	t.Logf("close: client %.0f ms, stubborn %.0f ms, screen %.0f ms", ms("client"), ms("stubborn"), ms("lock"))
	if err := a.Run(ctx, "client", nil); err == nil {
		t.Fatal("client started from a closed vault")
	}
	if err := a.Open(ctx, "sessions", app.OpenOptions{}); err == nil {
		t.Fatal("open without the key")
	}

	// 2. Poll failure: the vault is locked, open is refused while the
	// failure lasts.
	p.pres.set(true, nil)
	eventually(t, "key visible", func() bool {
		r, err := cl.Call(ctx, ipc.Request{Op: ipc.OpPing})
		return err == nil && r.KeyPresent && r.Healthy
	})
	must(os.WriteFile(filepath.Join(d, "holder-pid"), nil, 0o600))
	openVault()
	p.pres.set(true, errors.New("sysfs not readable"))
	eventually(t, "vault locked on poll failure", func() bool { return state() == vault.StateClosed })
	if err := a.Open(ctx, "sessions", app.OpenOptions{}); err == nil || state() != vault.StateClosed {
		t.Fatalf("open during poll failure: %v", err)
	}

	// 3. Device events error: the watcher closes everything and exits.
	p.pres.set(true, nil)
	eventually(t, "poll healthy again", func() bool {
		r, err := cl.Call(ctx, ipc.Request{Op: ipc.OpPing})
		return err == nil && r.Healthy && r.KeyPresent
	})
	openVault()
	p.notif.fail <- errors.New("netlink: ENOBUFS")
	if err := waitStop(wdone); err == nil {
		t.Fatal("watcher exited without an error after the events failure")
	}
	wcancel()
	if state() != vault.StateClosed {
		t.Fatal("vault not locked after the events error")
	}
	if _, err := cl.Call(ctx, ipc.Request{Op: ipc.OpPing}); !errors.Is(err, ipc.ErrNoWatcher) {
		t.Fatalf("socket after the watcher exit: %v", err)
	}

	// 4. Watcher stop (service SIGTERM): everything closed.
	wcancel, wdone = startWatch()
	openVault()
	locksBefore = p.lock.count()
	wcancel()
	_ = waitStop(wdone)
	if state() != vault.StateClosed || p.lock.count() <= locksBefore {
		t.Fatalf("watcher stop: vault %v, screen locks %d", state(), p.lock.count()-locksBefore)
	}

	// 5. Journal not writable: no open, and the key is not queried.
	wcancel, wdone = startWatch()
	defer func() { wcancel(); _ = waitStop(wdone) }()
	p.auth.mu.Lock()
	callsBefore := p.auth.calls
	p.auth.mu.Unlock()
	must(os.Chmod(l.Journal(), 0o400))
	if err := a.Open(ctx, "sessions", app.OpenOptions{}); err == nil {
		t.Fatal("open without the journal")
	}
	must(os.Chmod(l.Journal(), 0o600))
	p.auth.mu.Lock()
	callsAfter, unlogged := p.auth.calls, p.auth.unlogged
	p.auth.mu.Unlock()
	if callsAfter != callsBefore {
		t.Fatal("key queried without a journal entry")
	}
	if state() != vault.StateClosed {
		t.Fatal("vault opened without the journal")
	}
	if len(unlogged) > 0 {
		t.Fatalf("assertion before the journal entry: %v", unlogged)
	}

	// 6. No secrets in the journal or in child program arguments and
	// environment.
	pwb, err := os.ReadFile(filepath.Join(d, "seen-pw"))
	must(err)
	var secrets [][]byte
	for _, pw := range strings.Split(strings.TrimSpace(string(pwb)), "\n") {
		if len(pw) < 16 {
			t.Fatalf("vault password shorter than 16 characters: %d", len(pw))
		}
		secrets = append(secrets, []byte(pw))
	}
	p.auth.mu.Lock()
	for _, o := range p.auth.outs {
		secrets = append(secrets, o, []byte(hex.EncodeToString(o)), []byte(base64.StdEncoding.EncodeToString(o)), []byte(base64.RawURLEncoding.EncodeToString(o)))
	}
	p.auth.mu.Unlock()
	if len(p.auth.outs) == 0 {
		t.Fatal("no key outputs")
	}
	secrets = append(secrets, []byte(phrase), []byte(strings.ReplaceAll(phrase, "-", "")))
	jb, err := os.ReadFile(l.Journal())
	must(err)
	pd, err := os.ReadFile(filepath.Join(d, "procdump"))
	must(err)
	lg, _ := os.ReadFile(filepath.Join(d, "log"))
	env := []byte(strings.Join(os.Environ(), "\n"))
	where := map[string][]byte{"journal": jb, "program arguments and environment": pd, "call log": lg, "keyer environment": env, "keyer output": errb.Bytes()}
	for name, hay := range where {
		for i, sec := range secrets {
			if bytes.Contains(hay, sec) {
				t.Errorf("secret %d found: %s", i, name)
			}
		}
	}
	if !bytes.Contains(pd, []byte("gocryptfs")) || !bytes.Contains(pd, []byte("LC_ALL=C")) && !bytes.Contains(pd, []byte("PATH=")) {
		t.Fatalf("process snapshot empty or without environment:\n%.300s", pd)
	}
	jf, err := os.Open(l.Journal())
	must(err)
	defer jf.Close()
	if _, err := journal.Verify(jf); err != nil {
		t.Fatalf("journal chain: %v", err)
	}
}
