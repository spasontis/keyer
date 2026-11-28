package platform

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/spasontis/keyer/internal/secret"
)

// The check runs in a child process: Harden disables dumps and changes
// limits, which must not affect the other package tests.
const hardenHelperEnv = "KEYER_TEST_HARDEN_MEMLOCK"

func TestHardenHelper(t *testing.T) {
	limit := os.Getenv(hardenHelperEnv)
	if limit == "" {
		t.Skip("helper process")
	}
	p := newPlatform()
	if limit == "64k" {
		var r unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &r); err != nil {
			t.Fatal(err)
		}
		r.Cur = 64 << 10
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &r); err != nil {
			t.Fatal(err)
		}
	}
	err := p.Harden()
	switch limit {
	case "64k":
		if err == nil {
			t.Fatal("Harden succeeded with RLIMIT_MEMLOCK 64 KiB")
		}
		if !strings.Contains(err.Error(), "64 KiB") {
			t.Fatalf("error does not name the limit: %v", err)
		}
		if secret.LockRequired() {
			t.Fatal("locking marked mandatory after the failure")
		}
	default:
		if err != nil {
			t.Skipf("environment limit too small for the probe: %v", err)
		}
		if !secret.LockRequired() {
			t.Fatal("locking did not become mandatory")
		}
		b, err := secret.NewLocked(64 << 10)
		if err != nil || !b.Locked() {
			t.Fatalf("64 KiB buffer not locked: %v", err)
		}
		b.Destroy()
	}
}

func runHardenHelper(t *testing.T, limit string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenHelper$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), hardenHelperEnv+"="+limit)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper process: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "--- SKIP") {
		t.Skipf("%s", out)
	}
}

// A small RLIMIT_MEMLOCK makes Harden fail (FAILED counts as LOCKED) instead
// of running with unlocked buffers.
func TestHardenFailsOnSmallMemlock(t *testing.T) { runHardenHelper(t, "64k") }

func TestHardenRequiresLock(t *testing.T) { runHardenHelper(t, "default") }
