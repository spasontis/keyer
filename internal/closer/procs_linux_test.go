package closer

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Test processes are a copy of sleep in a temp directory: the program path
// is unique, so foreign processes cannot match.

func sleepCopy(t *testing.T, dir, name string) string {
	t.Helper()
	src, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	p := filepath.Join(dir, name)
	out, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p, os.TempDir()+"/") {
		t.Fatalf("test program outside the temp directory: %s", p)
	}
	return p
}

type child struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func startChild(t *testing.T, cmd *exec.Cmd) *child {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &child{cmd: cmd, done: make(chan struct{})}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-c.done
	})
	go func() { _ = cmd.Wait(); close(c.done) }()
	return c
}

func (c *child) exited(d time.Duration) bool {
	select {
	case <-c.done:
		return true
	case <-time.After(d):
		return false
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestProcFSFindTerminate(t *testing.T) {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cl := sleepCopy(t, d, "client")
	other := sleepCopy(t, d, "other")
	a := startChild(t, exec.Command(cl, "30"))
	b := startChild(t, exec.Command(other, "30"))
	ps := NewProcFS()
	ctx := context.Background()
	var found []Proc
	waitFor(t, func() bool {
		found, err = ps.Find(ctx, []string{cl})
		return err == nil && len(found) == 1
	})
	if found[0].PID != a.cmd.Process.Pid || found[0].Exe != cl {
		t.Fatalf("%+v", found)
	}
	// A link to the program matches the real path.
	link := filepath.Join(d, "link")
	if err := os.Symlink(cl, link); err != nil {
		t.Fatal(err)
	}
	if f, _ := ps.Find(ctx, []string{link}); len(f) != 1 {
		t.Fatalf("via link: %+v", f)
	}
	if !ps.Alive(found[0]) {
		t.Fatal("live process not Alive")
	}
	// Same pid, different program: not the same process.
	fake := Proc{PID: b.cmd.Process.Pid, Exe: cl}
	if ps.Alive(fake) {
		t.Fatal("foreign program under the same pid is Alive")
	}
	if err := ps.Terminate(fake); !errors.Is(err, ErrNotSame) {
		t.Fatalf("signal to another program: %v", err)
	}
	if b.exited(100 * time.Millisecond) {
		t.Fatal("process of another program terminated")
	}
	if err := ps.Terminate(found[0]); err != nil {
		t.Fatal(err)
	}
	if !a.exited(3 * time.Second) {
		t.Fatal("SIGTERM did not stop the client")
	}
	if ps.Alive(found[0]) {
		t.Fatal("exited process is Alive")
	}
	if _, err := ps.Find(ctx, []string{"rel/path"}); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestProcFSSkipsSelfAndOtherUID(t *testing.T) {
	ctx := context.Background()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	found, err := NewProcFS().Find(ctx, []string{exe})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range found {
		if p.PID == os.Getpid() {
			t.Fatal("own process in the result")
		}
	}
	if err := NewProcFS().Kill(Proc{PID: os.Getpid(), Exe: exe}); !errors.Is(err, ErrNotSame) {
		t.Fatalf("signal to self: %v", err)
	}
	d := t.TempDir()
	cl := sleepCopy(t, d, "client")
	startChild(t, exec.Command(cl, "30"))
	ps := NewProcFS()
	waitFor(t, func() bool { f, _ := ps.Find(ctx, []string{cl}); return len(f) == 1 })
	other := &ProcFS{UID: os.Getuid() + 1}
	if f, _ := other.Find(ctx, []string{cl}); len(f) != 0 {
		t.Fatal("process attributed to another user")
	}
}

// A stubborn process (SIGTERM ignored) is stopped by SIGKILL via Closer.
func TestProcFSCloserKill(t *testing.T) {
	d := t.TempDir()
	cl := sleepCopy(t, d, "stubborn")
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	c := startChild(t, exec.Command(sh, "-c", `trap "" TERM; exec "$0" 30`, cl))
	ps := NewProcFS()
	ctx := context.Background()
	waitFor(t, func() bool { f, _ := ps.Find(ctx, []string{cl}); return len(f) == 1 })
	cr := &Closer{Procs: ps, Grace: 300 * time.Millisecond, Poll: 20 * time.Millisecond}
	rep := cr.Close(ctx, Plan{Reason: "test", Clients: []string{cl}})
	if err := rep.Err(); err != nil && !strings.Contains(err.Error(), "screen") {
		t.Fatalf("report: %v", err)
	}
	if !c.exited(3 * time.Second) {
		t.Fatal("SIGKILL did not stop the process")
	}
}

func TestProcFSHolders(t *testing.T) {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mnt := filepath.Join(d, "mnt")
	if err := os.MkdirAll(filepath.Join(mnt, "profile"), 0o700); err != nil {
		t.Fatal(err)
	}
	cl := sleepCopy(t, d, "holder")
	outside := filepath.Join(d, "outside")
	os.Mkdir(outside, 0o700)

	cmdCwd := exec.Command(cl, "30")
	cmdCwd.Dir = filepath.Join(mnt, "profile")
	byCwd := startChild(t, cmdCwd)

	file := filepath.Join(mnt, "db")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	cmdFd := exec.Command(cl, "30")
	cmdFd.Stdin = f
	cmdFd.Dir = outside
	byFd := startChild(t, cmdFd)
	f.Close()
	// A deleted file stays open: the "... (deleted)" link is inside too.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}

	cmdNo := exec.Command(cl, "30")
	cmdNo.Dir = outside
	none := startChild(t, cmdNo)

	ps := NewProcFS()
	ctx := context.Background()
	var hs []Proc
	waitFor(t, func() bool {
		hs, err = ps.Holders(ctx, mnt)
		return err == nil && len(hs) == 2
	})
	got := map[int]bool{}
	for _, h := range hs {
		got[h.PID] = true
	}
	if !got[byCwd.cmd.Process.Pid] || !got[byFd.cmd.Process.Pid] || got[none.cmd.Process.Pid] {
		t.Fatalf("holders %+v", hs)
	}
	// A directory with a similar name prefix does not match.
	if hs, _ := ps.Holders(ctx, mnt[:len(mnt)-1]); len(hs) != 0 {
		t.Fatalf("name prefix matched: %+v", hs)
	}
}

func TestMapsHold(t *testing.T) {
	p := filepath.Join(t.TempDir(), "maps")
	os.WriteFile(p, []byte(strings.Join([]string{
		"55d0c0a00000-55d0c0a02000 r--p 00000000 08:01 123 /usr/bin/cat",
		"7f0000000000-7f0000001000 rw-p 00000000 00:00 0 [heap]",
		"7f0000001000-7f0000002000 r--s 00000000 00:4d 77 /m/mnt/Profile with space/db (deleted)",
	}, "\n")), 0o600)
	if !mapsHold(p, "/m/mnt") {
		t.Fatal("mapped file not found")
	}
	if mapsHold(p, "/m/mn") || mapsHold(p, "/usr/bin/ca") {
		t.Fatal("name prefix matched")
	}
}

// An exited but unreaped process (zombie) is not Alive.
func TestProcFSZombie(t *testing.T) {
	cl := sleepCopy(t, t.TempDir(), "zombie")
	cmd := exec.Command(cl, "0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	ps := NewProcFS()
	p := Proc{PID: cmd.Process.Pid, Exe: cl}
	waitFor(t, func() bool { return ps.zombie(p.PID) })
	if ps.Alive(p) {
		t.Fatal("zombie is Alive")
	}
}
