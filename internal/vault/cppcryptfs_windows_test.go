package vault

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fake cppcryptfsctl: a copy of the test binary. Writes arguments and
// stdin to log files, creates gocryptfs.conf on --init.
func TestMain(m *testing.M) {
	if log := os.Getenv("KEYER_FAKE_CTL_LOG"); log != "" {
		in, _ := io.ReadAll(os.Stdin)
		_ = os.WriteFile(log+".args", []byte(strings.Join(os.Args[1:], "\n")), 0o600)
		_ = os.WriteFile(log+".stdin", in, 0o600)
		for _, a := range os.Args[1:] {
			if strings.HasPrefix(a, "--init=") {
				_ = os.WriteFile(filepath.Join(strings.TrimPrefix(a, "--init="), "gocryptfs.conf"), []byte("{}"), 0o600)
			}
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fakeTools(t *testing.T) (CppcryptfsTools, string) {
	t.Helper()
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	ctl := filepath.Join(dir, "cppcryptfsctl.exe")
	if err := os.WriteFile(ctl, b, 0o700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "ctl")
	t.Setenv("KEYER_FAKE_CTL_LOG", log)
	return CppcryptfsTools{
		Exe:     filepath.Join(dir, "cppcryptfs.exe"),
		Ctl:     ctl,
		Dokan:   filepath.Join(dir, "dokan2.sys"),
		PIDFile: filepath.Join(dir, "run", "cppcryptfs.pid"),
	}, log
}

func TestPointState(t *testing.T) {
	dir := t.TempDir()
	if st, err := PointState(filepath.Join(dir, "none")); err != nil || st != StateClosed {
		t.Fatalf("no directory: %v %v", st, err)
	}
	mnt := filepath.Join(dir, "mnt")
	if err := os.Mkdir(mnt, 0o700); err != nil {
		t.Fatal(err)
	}
	if st, err := PointState(mnt); err != nil || st != StateClosed {
		t.Fatalf("empty directory: %v %v", st, err)
	}
	f := filepath.Join(dir, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := PointState(f); st != StateFail {
		t.Fatalf("file in place of the mount point: %v", st)
	}
	if err := emptyPlainDir(mnt); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mnt, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := emptyPlainDir(mnt); err == nil {
		t.Fatal("non-empty mount point accepted")
	}
}

func TestNewCppcryptfs(t *testing.T) {
	root := t.TempDir()
	for _, b := range []string{"cppcryptfs", "gocryptfs"} {
		if _, err := NewCppcryptfs(Spec{Place: "p", Root: root, Backend: b}, CppcryptfsTools{}); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
	}
	if _, err := NewCppcryptfs(Spec{Place: "p", Root: root, Backend: "sparsebundle"}, CppcryptfsTools{}); err == nil {
		t.Fatal("foreign backend accepted")
	}
	if _, err := NewCppcryptfs(Spec{Place: "p", Root: "rel", Backend: "cppcryptfs"}, CppcryptfsTools{}); err == nil {
		t.Fatal("relative root accepted")
	}
}

// The password goes only to cppcryptfsctl stdin, twice; it is not in the arguments.
func TestCreatePasswordViaStdin(t *testing.T) {
	tools, log := fakeTools(t)
	root := t.TempDir()
	v, err := NewCppcryptfs(Spec{Place: "p", Root: root, Backend: "cppcryptfs"}, tools)
	if err != nil {
		t.Fatal(err)
	}
	pw := []byte(cppTestPW)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := v.Create(ctx, pw); err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(log + ".args")
	in, _ := os.ReadFile(log + ".stdin")
	if strings.Contains(string(args), cppTestPW) {
		t.Fatal("password in arguments")
	}
	if string(in) != cppTestPW+"\r\n"+cppTestPW+"\r\n" {
		t.Fatalf("stdin: %q", in)
	}
	if !strings.Contains(string(args), "--init="+filepath.Join(root, "cipher")) {
		t.Fatalf("arguments: %q", args)
	}
	if err := v.Create(ctx, pw); err == nil {
		t.Fatal("second create accepted")
	}
}

// Without the watcher instance there is no open, cppcryptfsctl is not called.
func TestOpenRequiresSupervisor(t *testing.T) {
	tools, log := fakeTools(t)
	root := t.TempDir()
	v, _ := NewCppcryptfs(Spec{Place: "p", Root: root, Backend: "cppcryptfs"}, tools)
	if err := os.MkdirAll(filepath.Join(root, "cipher"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cipher", "gocryptfs.conf"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(v.MountPoint(), 0o700); err != nil {
		t.Fatal(err)
	}
	err := v.Open(context.Background(), []byte(cppTestPW))
	if !errors.Is(err, ErrNotSupervised) {
		t.Fatalf("open without the watcher: %v", err)
	}
	if _, err := os.Stat(log + ".stdin"); err == nil {
		t.Fatal("cppcryptfsctl received the password without the watcher")
	}
	if err := v.Open(context.Background(), []byte("bad")); err == nil {
		t.Fatal("bad password accepted")
	}
}

func TestCloseClosedIsNoop(t *testing.T) {
	v, _ := NewCppcryptfs(Spec{Place: "p", Root: t.TempDir(), Backend: "cppcryptfs"}, CppcryptfsTools{})
	if err := v.Close(context.Background(), true); err != nil {
		t.Fatalf("closing a closed vault: %v", err)
	}
}

func TestSupervisedPID(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "pid")
	if _, err := supervisedPID(p); !errors.Is(err, ErrNotSupervised) {
		t.Fatalf("no file: %v", err)
	}
	if err := writePID(p, 4242); err != nil {
		t.Fatal(err)
	}
	if pid, err := supervisedPID(p); err != nil || pid != 4242 {
		t.Fatalf("%d %v", pid, err)
	}
	_ = os.WriteFile(p, []byte("x"), 0o600)
	if _, err := supervisedPID(p); !errors.Is(err, ErrNotSupervised) {
		t.Fatalf("garbage in file: %v", err)
	}
}
