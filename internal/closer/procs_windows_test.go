package closer

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"
)

// Fake process: a copy of the test program in a temp directory
// that keeps a file open and waits.
func TestMain(m *testing.M) {
	if f := os.Getenv("KEYER_TEST_HOLD"); f != "" {
		h, err := os.OpenFile(f, os.O_RDWR|os.O_CREATE, 0o600)
		if err == nil {
			defer h.Close()
		}
		time.Sleep(60 * time.Second)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func startHelper(t *testing.T) (*exec.Cmd, string, string) {
	t.Helper()
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "keyer-helper.exe")
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.Create(exe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	src.Close()
	dst.Close()
	mnt := filepath.Join(dir, "mnt")
	if err := os.Mkdir(mnt, 0o700); err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(mnt, "held.dat")
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "KEYER_TEST_HOLD="+held)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(held); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return cmd, exe, mnt
}

func TestWindowsProcs(t *testing.T) {
	cmd, exe, mnt := startHelper(t)
	ps, err := NewWindowsProcs()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	found, err := ps.Find(ctx, []string{exe})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].PID != cmd.Process.Pid {
		t.Fatalf("Find: %+v", found)
	}
	p := found[0]
	if !ps.Alive(p) {
		t.Fatal("live process not alive")
	}
	if ps.Alive(Proc{PID: p.PID, Exe: `C:\other\program.exe`}) {
		t.Fatal("process with another program counted as the same")
	}
	holders, err := ps.Holders(ctx, mnt)
	if err != nil {
		t.Fatalf("Holders: %v", err)
	}
	var held bool
	for _, h := range holders {
		if h.PID == p.PID {
			held = true
		}
	}
	if !held {
		t.Fatalf("file holder not found: %+v", holders)
	}
	// The fake process has no windows: graceful termination returns no error.
	if err := ps.Terminate(p); err != nil {
		t.Fatal(err)
	}
	if err := ps.Kill(p); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for ps.Alive(p) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if ps.Alive(p) {
		t.Fatal("process alive after Kill")
	}
}

func TestRMLayout(t *testing.T) {
	if s := unsafe.Sizeof(rmProcessInfo{}); s != 668 {
		t.Fatalf("RM_PROCESS_INFO: %d bytes, expected 668", s)
	}
	if s := unsafe.Sizeof(rmUniqueProcess{}); s != 12 {
		t.Fatalf("RM_UNIQUE_PROCESS: %d bytes, expected 12", s)
	}
}

func TestHiddenRunner(t *testing.T) {
	if err := (HiddenRunner{}).Run(context.Background(), []string{"cmd.exe", "/c", "exit"}); err == nil {
		t.Fatal("relative path accepted")
	}
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if err := (HiddenRunner{}).Run(context.Background(), []string{sys, "/c", "exit 0"}); err != nil {
		t.Fatal(err)
	}
	if err := (HiddenRunner{}).Run(context.Background(), []string{sys, "/c", "exit 3"}); err == nil {
		t.Fatal("exit code 3 gave no error")
	}
}

// Compile-time size checks (see fido/webauthn_windows_test.go).
const (
	_ = uintptr(unsafe.Sizeof(rmProcessInfo{})-668) + uintptr(668-unsafe.Sizeof(rmProcessInfo{}))
	_ = uintptr(unsafe.Sizeof(rmUniqueProcess{})-12) + uintptr(12-unsafe.Sizeof(rmUniqueProcess{}))
)
