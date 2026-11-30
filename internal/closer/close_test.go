package closer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/vault"
	"github.com/spasontis/keyer/internal/vault/vaulttest"
)

// fakeDir is an absolute directory on every OS for fake tool paths.
var fakeDir = func() string {
	if runtime.GOOS == "windows" {
		return `C:\fake`
	}
	return "/fake"
}()

func fk(name string) string { return filepath.Join(fakeDir, name) }

// trace — shared call order of all fakes.
type trace struct {
	mu  sync.Mutex
	log []string
}

func (t *trace) add(f string, a ...any) {
	t.mu.Lock()
	t.log = append(t.log, fmt.Sprintf(f, a...))
	t.mu.Unlock()
}

func (t *trace) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.Join(t.log, "\n")
}

func (t *trace) index(s string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, l := range t.log {
		if l == s {
			return i
		}
	}
	return -1
}

type fakeProcs struct {
	tr       *trace
	mu       sync.Mutex
	alive    map[int]Proc
	stubborn map[int]bool // SIGTERM has no effect
	immortal map[int]bool // SIGKILL has no effect
	holders  map[string][]int
	findErr  error
}

func newProcs(tr *trace, procs ...Proc) *fakeProcs {
	f := &fakeProcs{tr: tr, alive: map[int]Proc{}, stubborn: map[int]bool{}, immortal: map[int]bool{}, holders: map[string][]int{}}
	for _, p := range procs {
		f.alive[p.PID] = p
	}
	return f
}

func (f *fakeProcs) Find(_ context.Context, exes []string) ([]Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.findErr != nil {
		return nil, f.findErr
	}
	var out []Proc
	for _, p := range f.alive {
		for _, e := range exes {
			if p.Exe == e {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func (f *fakeProcs) Holders(_ context.Context, dir string) ([]Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Proc
	for _, pid := range f.holders[dir] {
		if p, ok := f.alive[pid]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeProcs) Terminate(p Proc) error {
	f.tr.add("term %d", p.PID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.stubborn[p.PID] {
		delete(f.alive, p.PID)
	}
	return nil
}

func (f *fakeProcs) Kill(p Proc) error {
	f.tr.add("kill %d", p.PID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.immortal[p.PID] {
		delete(f.alive, p.PID)
	}
	return nil
}

func (f *fakeProcs) Alive(p Proc) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.alive[p.PID]
	return ok
}

type fakeLocker struct {
	tr  *trace
	err error
}

func (l *fakeLocker) Lock(context.Context) error { l.tr.add("lock"); return l.err }

type fakeRunner struct {
	tr   *trace
	fail map[string]bool
}

func (r *fakeRunner) Run(_ context.Context, argv []string) error {
	r.tr.add("run %s", strings.Join(argv, " "))
	if r.fail[filepath.Base(argv[0])] {
		re := &RunError{Prog: filepath.Base(argv[0]), Err: errors.New("refused")}
		if re.Prog == "systemctl" {
			re.Stderr = "Unit secret-svc.service not loaded"
		}
		return re
	}
	return nil
}

func newCloser(tr *trace, procs *fakeProcs) (*Closer, *journal.Memory) {
	j := &journal.Memory{}
	return &Closer{
		Procs: procs, Locker: &fakeLocker{tr: tr}, Runner: &fakeRunner{tr: tr},
		Tools: Tools{SSH: fk("ssh"), SSHAdd: fk("ssh-add")}, Journal: j,
		Grace: 50 * time.Millisecond, Poll: 5 * time.Millisecond,
	}, j
}

func openFake(t *testing.T, tr *trace, name string) *vaulttest.Fake {
	t.Helper()
	f := vaulttest.New(t, vault.Spec{Place: name, Root: filepath.Join(t.TempDir(), name)})
	ctx := context.Background()
	if err := f.Create(ctx, []byte("pw")); err != nil {
		t.Fatal(err)
	}
	if err := f.Open(ctx, []byte("pw")); err != nil {
		t.Fatal(err)
	}
	f.OnClose = func(force bool) { tr.add("vault %s force=%v", name, force) }
	return f
}

func TestCloseOrder(t *testing.T) {
	tr := &trace{}
	procs := newProcs(tr, Proc{1, "/opt/tg/Telegram"}, Proc{2, "/opt/srv/serve"}, Proc{3, "/other/prog"})
	c, j := newCloser(tr, procs)
	v := openFake(t, tr, "sessions")
	rep := c.Close(context.Background(), Plan{
		Groups: []Group{{
			Clients:  []string{"/opt/tg/Telegram"},
			Services: []Service{{Name: "serve", Stop: []string{fk("systemctl"), "stop"}, Match: []string{"/opt/srv/serve"}}},
			Vaults:   []vault.Vault{v},
		}},
		SSHControlDirs: []string{t.TempDir()},
		AgentClear:     true, LockScreen: true,
	})
	if err := rep.Err(); err != nil {
		t.Fatal(err)
	}
	order := []string{"term 1", "run " + fk("systemctl") + " stop", "term 2", "vault sessions force=false", "run " + fk("ssh-add") + " -D", "lock"}
	last := -1
	for _, s := range order {
		i := tr.index(s)
		if i <= last {
			t.Fatalf("order broken at %q:\n%s", s, tr)
		}
		last = i
	}
	if tr.index("term 3") >= 0 {
		t.Fatal("foreign process closed")
	}
	ev := j.Events()
	if ev[0] != journal.CloseStart || ev[len(ev)-1] != journal.CloseDone {
		t.Fatalf("journal %v", ev)
	}
	if st, _ := v.State(context.Background()); st != vault.StateClosed {
		t.Fatal("vault open")
	}
}

func TestCloseLockFirst(t *testing.T) {
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr, Proc{1, "/c"}))
	c.Close(context.Background(), Plan{Groups: []Group{{Clients: []string{"/c"}}}, LockScreen: true, LockFirst: true})
	if tr.index("lock") != 0 || tr.index("term 1") != 1 {
		t.Fatalf("lock not first:\n%s", tr)
	}
}

func TestCloseStubbornKilled(t *testing.T) {
	tr := &trace{}
	procs := newProcs(tr, Proc{7, "/c"})
	procs.stubborn[7] = true
	c, _ := newCloser(tr, procs)
	rep := c.Close(context.Background(), Plan{Groups: []Group{{Clients: []string{"/c"}}}})
	if err := rep.Err(); err != nil {
		t.Fatal(err)
	}
	if tr.index("term 7") < 0 || tr.index("kill 7") < tr.index("term 7") {
		t.Fatalf("no SIGKILL after SIGTERM:\n%s", tr)
	}
}

func TestCloseContinuesAfterErrors(t *testing.T) {
	tr := &trace{}
	procs := newProcs(tr)
	procs.findErr = errors.New("process poll failed")
	c, j := newCloser(tr, procs)
	c.Runner = &fakeRunner{tr: tr, fail: map[string]bool{"ssh-add": true, "systemctl": true}}
	c.Locker = &fakeLocker{tr: tr, err: errors.New("screen not locked")}
	v := openFake(t, tr, "a")
	rep := c.Close(context.Background(), Plan{
		Groups: []Group{{
			Clients:  []string{"/c"},
			Services: []Service{{Name: "secret-svc", Stop: []string{fk("systemctl")}}},
			Vaults:   []vault.Vault{v},
		}},
		AgentClear: true, LockScreen: true,
	})
	err := rep.Err()
	if err == nil {
		t.Fatal("step errors not visible")
	}
	for _, s := range []string{"clients", "ssh", "screen", "services service-1 stop"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("no error for step %s: %v", s, err)
		}
	}
	// The service name and stop program stderr are settings data from the vault:
	// neither the journal outside the vault nor the report contains them.
	if strings.Contains(err.Error(), "secret-svc") || strings.Contains(err.Error(), "systemctl") {
		t.Errorf("report discloses settings: %v", err)
	}
	for _, e := range j.Entries {
		if strings.Contains(e.Place+e.Detail, "secret-svc") || strings.Contains(e.Detail, "systemctl") {
			t.Errorf("journal discloses settings: %+v", e)
		}
	}
	if tr.index("vault a force=false") < 0 || tr.index("lock") < 0 {
		t.Fatalf("steps after the error not executed:\n%s", tr)
	}
	found := false
	for _, e := range j.Entries {
		if e.Result == journal.ResultError {
			found = true
		}
	}
	if !found {
		t.Fatal("error result not written to the journal")
	}
}

func TestCloseLockWithoutLocker(t *testing.T) {
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	c.Locker = nil
	rep := c.Close(context.Background(), Plan{LockScreen: true})
	if err := rep.Err(); err == nil || !strings.Contains(err.Error(), "screen") {
		t.Fatalf("missing screen lock is not an error: %v", err)
	}
}

func TestVaultBusyThenHolders(t *testing.T) {
	tr := &trace{}
	procs := newProcs(tr, Proc{9, "/bin/holder"})
	c, _ := newCloser(tr, procs)
	v := openFake(t, tr, "a")
	procs.holders[v.MountPoint()] = []int{9}
	v.CloseErr = errors.New("busy")
	// Holder stopped: graceful close succeeds.
	v.OnClose = func(force bool) {
		tr.add("vault force=%v", force)
		if !procs.Alive(Proc{PID: 9}) {
			v.CloseErr = nil
		}
	}
	rep := c.Close(context.Background(), Plan{Groups: []Group{{Vaults: []vault.Vault{v}}}})
	if err := rep.Err(); err != nil {
		t.Fatalf("%v\n%s", err, tr)
	}
	if tr.index("term 9") < 0 || tr.index("term 9") > tr.index("vault force=false")+1 {
		t.Fatalf("holder not stopped between attempts:\n%s", tr)
	}
	if tr.index("vault force=true") >= 0 {
		t.Fatal("forced close without need")
	}
}

func TestVaultStuckFailed(t *testing.T) {
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	v := openFake(t, tr, "a")
	v.Stuck = true
	rep := c.Close(context.Background(), Plan{Groups: []Group{{Vaults: []vault.Vault{v}}}, LockScreen: true})
	if err := rep.Err(); len(rep.Failed) != 1 || err == nil || !strings.Contains(err.Error(), "FAILED") {
		t.Fatalf("FAILED not reported: %+v", rep)
	}
	if tr.index("vault a force=true") < 0 {
		t.Fatal("no forced close")
	}
	if tr.index("lock") < 0 {
		t.Fatal("screen not locked on vault failure")
	}
	// Retry: the vault is released and RetryStuck closes it.
	v.Stuck = false
	left := c.RetryStuck(context.Background(), []vault.Vault{v}, time.Millisecond)
	if len(left) != 0 {
		t.Fatal("retry did not close")
	}
}

func TestVaultStateErrorStillClosed(t *testing.T) {
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	v := openFake(t, tr, "a")
	v.StateErr = errors.New("mount poll failed")
	rep := c.Close(context.Background(), Plan{Groups: []Group{{Vaults: []vault.Vault{v}}}})
	if tr.index("vault a force=false") < 0 || tr.index("vault a force=true") < 0 {
		t.Fatalf("vault with unknown state not closed:\n%s", tr)
	}
	if len(rep.Failed) != 1 {
		t.Fatal("unconfirmed close is not FAILED")
	}
}

func TestSSHSockets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no ControlMaster on Windows")
	}
	dir, err := os.MkdirTemp("", "kcm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	for _, n := range []string{"a", "b"} {
		ln, err := net.Listen("unix", filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
	}
	os.WriteFile(filepath.Join(dir, "plain"), nil, 0o600)
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	rep := c.Close(context.Background(), Plan{SSHControlDirs: []string{dir, filepath.Join(dir, "missing")}})
	if err := rep.Err(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a", "b"} {
		if tr.index("run "+fk("ssh")+" -O exit -S "+filepath.Join(dir, n)+" x") < 0 {
			t.Fatalf("socket %s not closed:\n%s", n, tr)
		}
	}
	if strings.Contains(tr.String(), "plain") {
		t.Fatal("regular file accepted as a socket")
	}
	if strings.Contains(tr.String(), "ssh-add") {
		t.Fatal("ssh-add -D without AgentClear")
	}
}

func TestExecRunnerRejectsRelative(t *testing.T) {
	if err := (ExecRunner{}).Run(context.Background(), []string{"ssh-add", "-D"}); err == nil {
		t.Fatal("program from PATH accepted")
	}
}

// A process that survives SIGKILL (stuck in the kernel, D state): the step
// fails, the close continues, the screen is locked.
func TestCloseKillNotConfirmed(t *testing.T) {
	tr := &trace{}
	procs := newProcs(tr, Proc{9, "/c"})
	procs.stubborn[9] = true
	procs.immortal[9] = true
	c, _ := newCloser(tr, procs)
	start := time.Now()
	rep := c.Close(context.Background(), Plan{Groups: []Group{{Clients: []string{"/c"}}}, LockScreen: true})
	if err := rep.Err(); err == nil || !strings.Contains(err.Error(), "still alive after forced termination") {
		t.Fatalf("step error: %v", err)
	}
	if tr.index("lock") < tr.index("kill 9") {
		t.Fatalf("screen not locked after a failed step:\n%s", tr)
	}
	if d := time.Since(start); d < KillWait {
		t.Fatalf("confirmation not awaited: %v", d)
	}
}

// Clients and services exhaust the overall deadline, yet the vault is still closed:
// the vault step has its own timeout, and forced close runs even after it.
func TestVaultClosedAfterTotalExhausted(t *testing.T) {
	tr := &trace{}
	procs := newProcs(tr, Proc{1, "/c"})
	procs.stubborn[1] = true
	procs.immortal[1] = true
	c, _ := newCloser(tr, procs)
	c.Total = 30 * time.Millisecond
	c.Grace = 200 * time.Millisecond
	c.StepTimeout = time.Second
	v := openFake(t, tr, "a")
	// Graceful close reports "busy": only forced close remains.
	v.CloseErr = errors.New("busy")
	parent, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	time.Sleep(20 * time.Millisecond)
	rep := c.Close(parent, Plan{Groups: []Group{{Clients: []string{"/c"}, Vaults: []vault.Vault{v}}}, AgentClear: true})
	if len(rep.Failed) != 0 {
		t.Fatalf("vault not closed: %v\n%s", rep.Err(), tr)
	}
	if st, _ := v.State(context.Background()); st != vault.StateClosed {
		t.Fatalf("state %v", st)
	}
	if tr.index("vault a force=true") < 0 {
		t.Fatalf("no forced close:\n%s", tr)
	}
	if tr.index("run "+fk("ssh-add")+" -D") < 0 {
		t.Fatalf("ssh-add -D not run after the deadline expired:\n%s", tr)
	}
}

// A locked vault also goes through Close: the backend restores mode 0500 on the mount point.
func TestClosedVaultStillClosed(t *testing.T) {
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	v := openFake(t, tr, "b")
	v.SetState(vault.StateClosed)
	rep := c.Close(context.Background(), Plan{Groups: []Group{{Vaults: []vault.Vault{v}}}})
	if err := rep.Err(); err != nil {
		t.Fatal(err)
	}
	if tr.index("vault b force=false") < 0 {
		t.Fatalf("Close not called for a locked vault:\n%s", tr)
	}
}

func TestMaxDuration(t *testing.T) {
	c := &Closer{}
	if got, want := c.MaxDuration(1, 2), 15*time.Second+2*(10*time.Second+10*time.Second)+10*time.Second; got != want {
		t.Fatalf("%v, expected %v", got, want)
	}
}

func TestMaxDurationGroups(t *testing.T) {
	c := &Closer{}
	// Three levels with one vault each: 3*15 + 3*20 + 10 s.
	if got, want := c.MaxDuration(3, 3), 115*time.Second; got != want {
		t.Fatalf("%v, expected %v", got, want)
	}
}

// TestCloseGroupsInOrder: a group is closed completely (clients, services,
// vault) before the next group starts; SSH and screen run once at the end.
func TestCloseGroupsInOrder(t *testing.T) {
	tr := &trace{}
	procs := newProcs(tr, Proc{1, "/opt/high/client"}, Proc{2, "/opt/high/serve"}, Proc{3, "/opt/low/client"}, Proc{4, "/opt/low/serve"})
	c, j := newCloser(tr, procs)
	high := openFake(t, tr, "high")
	low := openFake(t, tr, "low")
	rep := c.Close(context.Background(), Plan{
		Groups: []Group{
			{Clients: []string{"/opt/high/client"}, Services: []Service{{Name: "hs", Match: []string{"/opt/high/serve"}}}, Vaults: []vault.Vault{high}},
			{Clients: []string{"/opt/low/client"}, Services: []Service{{Name: "ls", Match: []string{"/opt/low/serve"}}}, Vaults: []vault.Vault{low}},
		},
		AgentClear: true, LockScreen: true,
	})
	if err := rep.Err(); err != nil {
		t.Fatal(err)
	}
	order := []string{"term 1", "term 2", "vault high force=false", "term 3", "term 4", "vault low force=false", "run " + fk("ssh-add") + " -D", "lock"}
	last := -1
	for _, s := range order {
		i := tr.index(s)
		if i <= last {
			t.Fatalf("order broken at %q:\n%s", s, tr)
		}
		last = i
	}
	// Service labels are numbered through the plan.
	var labels []string
	for _, s := range rep.Steps {
		if s.Step == StepServices {
			labels = append(labels, s.Name)
		}
	}
	if strings.Join(labels, ",") != "service-1,service-2" {
		t.Fatalf("service labels %v", labels)
	}
	if n := strings.Count(strings.Join(j.Events(), ","), journal.CloseStart); n != 1 {
		t.Fatalf("close-start %d times", n)
	}
	if vs := (Plan{Groups: []Group{{Vaults: []vault.Vault{high}}, {Vaults: []vault.Vault{low}}}}).Vaults(); len(vs) != 2 || vs[0].Name() != "high" {
		t.Fatalf("Vaults %v", vs)
	}
}

// TestCloseGroupsLockFirst: lock_first locks once, before the first group.
func TestCloseGroupsLockFirst(t *testing.T) {
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	a, b := openFake(t, tr, "a"), openFake(t, tr, "b")
	c.Close(context.Background(), Plan{Groups: []Group{{Vaults: []vault.Vault{a}}, {Vaults: []vault.Vault{b}}}, LockScreen: true, LockFirst: true})
	if i := tr.index("lock"); i != 0 || strings.Count(tr.String(), "lock") != 1 {
		t.Fatalf("lock:\n%s", tr)
	}
}

// sshHangRunner blocks on ssh until its context ends.
type sshHangRunner struct{ tr *trace }

func (r *sshHangRunner) Run(ctx context.Context, argv []string) error {
	r.tr.add("run %s", strings.Join(argv, " "))
	if filepath.Base(argv[0]) == "ssh" {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

// Guard: a failed `ssh -O exit` (stale socket, mux mismatch) left the
// socket in place, and ControlMaster auto kept serving sessions without
// the key until ControlPersist ran out.
func TestFailedMasterExitRemovesSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no ControlMaster on Windows")
	}
	dir, err := os.MkdirTemp("", "kcm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "a")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	c.Runner = &fakeRunner{tr: tr, fail: map[string]bool{"ssh": true}}
	rep := c.Close(context.Background(), Plan{SSHControlDirs: []string{dir}})
	if err := rep.Err(); err != nil {
		t.Fatalf("socket removed, close must be confirmed: %v", err)
	}
	if _, err := os.Stat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket file left after a failed -O exit: %v", err)
	}
}

// A hung master costs one SocketTimeout, not the whole SSH step: the next
// socket and ssh-add -D still run.
func TestHungMasterDoesNotBlockOthers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no ControlMaster on Windows")
	}
	dir, err := os.MkdirTemp("", "kcm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	for _, n := range []string{"a", "b", "c"} {
		ln, err := net.Listen("unix", filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
	}
	tr := &trace{}
	c, _ := newCloser(tr, newProcs(tr))
	c.Runner = &sshHangRunner{tr: tr}
	c.Close(context.Background(), Plan{SSHControlDirs: []string{dir}, AgentClear: true})
	for _, n := range []string{"a", "b", "c"} {
		if _, err := os.Stat(filepath.Join(dir, n)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("socket %s left", n)
		}
	}
	if tr.index("run "+fk("ssh-add")+" -D") < 0 {
		t.Fatalf("ssh-add -D not reached:\n%s", tr)
	}
}
