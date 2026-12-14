package platform

import (
	"os"
	"strings"
	"testing"
)

// /dev/shm is tmpfs on every supported distribution; the test directory of
// go test is usually on disk, and is checked only when it is not tmpfs.
func TestMemoryBacked(t *testing.T) {
	var p linuxPlatform
	if _, err := os.Stat("/dev/shm"); err == nil {
		if err := p.MemoryBacked("/dev/shm"); err != nil {
			t.Fatalf("/dev/shm: %v", err)
		}
	}
	d := t.TempDir()
	if err := p.MemoryBacked(d); err != nil && !strings.Contains(err.Error(), "not on tmpfs") {
		t.Fatalf("%s: %v", d, err)
	}
	if err := p.MemoryBacked(d + "/missing"); err == nil {
		t.Fatal("missing directory accepted")
	}
}
