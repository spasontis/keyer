package secret

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type pageCalls struct{ lock, unlock map[uintptr]int }

func fakeMlocker(size uintptr, fail func(p uintptr) bool) (*Mlocker, *pageCalls) {
	c := &pageCalls{lock: map[uintptr]int{}, unlock: map[uintptr]int{}}
	m := &Mlocker{pages: map[uintptr]int{}, size: size}
	m.lock = func(p, n uintptr) error {
		if n != size || p%size != 0 {
			return fmt.Errorf("page %#x size %d not aligned", p, n)
		}
		if fail != nil && fail(p) {
			return unix.ENOMEM
		}
		c.lock[p]++
		return nil
	}
	m.unlock = func(p, n uintptr) error { c.unlock[p]++; return nil }
	return m, c
}

func addr(b []byte) uintptr { return uintptr(unsafe.Pointer(unsafe.SliceData(b))) }

// Two buffers on one page: unlocking the first does not unlock the second.
func TestMlockerSharedPage(t *testing.T) {
	const size = 4096
	m, c := fakeMlocker(size, nil)
	backing := make([]byte, 3*size)
	base := (addr(backing) + size - 1) &^ (size - 1)
	off := int(base - addr(backing))
	a := backing[off : off+16]
	b := backing[off+100 : off+132]
	if err := m.Lock(a); err != nil {
		t.Fatal(err)
	}
	if err := m.Lock(b); err != nil {
		t.Fatal(err)
	}
	if c.lock[base] != 1 || m.Pages() != 1 {
		t.Fatalf("page locks %d, pages %d", c.lock[base], m.Pages())
	}
	if err := m.Unlock(a); err != nil {
		t.Fatal(err)
	}
	if c.unlock[base] != 0 {
		t.Fatal("page unlocked while a second buffer is on it")
	}
	if err := m.Unlock(b); err != nil {
		t.Fatal(err)
	}
	if c.unlock[base] != 1 || m.Pages() != 0 {
		t.Fatalf("unlocks %d, pages %d", c.unlock[base], m.Pages())
	}
}

// A buffer across a page boundary locks both pages; a failure on the second
// rolls back the first.
func TestMlockerSpanAndRollback(t *testing.T) {
	const size = 4096
	backing := make([]byte, 4*size)
	base := (addr(backing) + size - 1) &^ (size - 1)
	off := int(base - addr(backing))
	x := backing[off+size-8 : off+size+8]

	m, c := fakeMlocker(size, nil)
	if err := m.Lock(x); err != nil {
		t.Fatal(err)
	}
	if c.lock[base] != 1 || c.lock[base+size] != 1 || m.Pages() != 2 {
		t.Fatalf("locks %v", c.lock)
	}

	m2, c2 := fakeMlocker(size, func(p uintptr) bool { return p == base+size })
	if err := m2.Lock(x); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("error %v", err)
	}
	if c2.unlock[base] != 1 || m2.Pages() != 0 {
		t.Fatalf("rollback: unlocks %d, pages %d", c2.unlock[base], m2.Pages())
	}
}

// Real mlock: the buffer is locked, no pages remain after Destroy.
func TestMlockerReal(t *testing.T) {
	m := NewMlocker()
	SetLocker(m)
	defer SetLocker(nil)
	b := New(32)
	if !b.Locked() {
		t.Skip("mlock unavailable: RLIMIT_MEMLOCK")
	}
	if m.Pages() == 0 {
		t.Fatal("no pages")
	}
	b.Destroy()
	if m.Pages() != 0 {
		t.Fatalf("pages after Destroy: %d", m.Pages())
	}
}

// Process hardening is checked in a child test process: the parent cannot
// read /proc/<pid>/environ and mem of a child of the same user.
func TestLinuxHardenChild(t *testing.T) {
	if os.Getenv("KEYER_HARDEN_CHILD") != "1" {
		t.Skip("helper process")
	}
	if err := (LinuxHardener{}).Harden(); err != nil {
		fmt.Println("ERROR", err)
		os.Exit(1)
	}
	// The vault poll reads its own mount table after hardening as well.
	if _, err := os.ReadFile("/proc/self/mountinfo"); err != nil {
		fmt.Println("ERROR mountinfo", err)
		os.Exit(1)
	}
	fmt.Println("OK")
	time.Sleep(10 * time.Second)
	os.Exit(0)
}

func TestLinuxHarden(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestLinuxHardenChild$")
	cmd.Env = append(os.Environ(), "KEYER_HARDEN_CHILD=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	buf := make([]byte, 256)
	n, _ := out.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "OK") {
		t.Fatalf("child: %q", buf[:n])
	}
	pid := cmd.Process.Pid
	for _, f := range []string{"environ", "mem"} {
		fh, err := os.Open(fmt.Sprintf("/proc/%d/%s", pid, f))
		if err == nil {
			fh.Close()
			t.Fatalf("/proc/%d/%s is readable by a process of the same user", pid, f)
		}
	}
	st, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(st), "\n") {
		if strings.HasPrefix(line, "Max core file size") {
			f := strings.Fields(line)
			if len(f) < 6 || f[4] != "0" || f[5] != "0" {
				t.Fatalf("RLIMIT_CORE: %q", line)
			}
		}
	}
}
