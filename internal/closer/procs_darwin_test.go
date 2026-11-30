//go:build darwin

package closer

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A sleep process from the test directory: Find locates it by path, Terminate
// stops it, another path does not match.
func TestDarwinProcs(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "sleep-copy")
	src, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Skip(err)
	}
	if err := os.WriteFile(exe, src, 0o755); err != nil {
		t.Fatal(err)
	}
	// macOS 26 kills a copied platform binary on exec (SIGKILL, exit 137): the
	// Apple signature is bound to the system path. An ad-hoc signature lets the
	// copy run; without it Find saw only a zombie and the test failed.
	if out, err := exec.Command("/usr/bin/codesign", "-f", "-s", "-", exe).CombinedOutput(); err != nil {
		t.Skipf("codesign: %v: %s", err, out)
	}
	cmd := exec.Command(exe, "30")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer cmd.Process.Kill()
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()

	ps := DarwinProcs{}
	ctx := context.Background()
	var found []Proc
	for i := 0; i < 50 && len(found) == 0; i++ {
		found, err = ps.Find(ctx, []string{exe})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(found) != 1 || found[0].PID != cmd.Process.Pid {
		t.Fatalf("found %v", found)
	}
	if other, _ := ps.Find(ctx, []string{"/bin/sleep"}); len(other) != 0 {
		for _, p := range other {
			if p.PID == cmd.Process.Pid {
				t.Fatal("matched by name, not by path")
			}
		}
	}
	if !ps.Alive(found[0]) {
		t.Fatal("not alive")
	}
	if ps.Alive(Proc{PID: found[0].PID, Exe: "/bin/other"}) {
		t.Fatal("alive under another path")
	}
	if err := ps.Terminate(found[0]); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM did not stop the process")
	}
	if ps.Alive(found[0]) {
		t.Fatal("alive after termination")
	}
	if err := ps.Kill(found[0]); err != nil {
		t.Fatalf("Kill of an exited process: %v", err)
	}
}
