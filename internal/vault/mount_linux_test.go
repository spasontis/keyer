package vault

import (
	"strings"
	"testing"
)

func TestParseMountInfo(t *testing.T) {
	in := strings.Join([]string{
		"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
		`90 22 0:50 / /home/u/pläce\040one/mnt rw,nosuid,nodev shared:5 master:2 - fuse.gocryptfs /home/u/pläce\040one/cipher rw,user_id=1000`,
		"91 22 0:51 / /m rw - tmpfs tmpfs rw",
		"92 91 0:52 / /m rw - fuse.gocryptfs /c rw",
	}, "\n") + "\n"
	ms, err := ParseMountInfo(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 4 {
		t.Fatalf("lines %d", len(ms))
	}
	m, ok := TopMount(ms, "/home/u/pläce one/mnt")
	if !ok || m.FSType != "fuse.gocryptfs" || m.Source != "/home/u/pläce one/cipher" || m.ID != "90" {
		t.Fatalf("%+v %v", m, ok)
	}
	top, _ := TopMount(ms, "/m")
	if top.ID != "92" {
		t.Fatalf("top mount %+v", top)
	}
	if _, ok := TopMount(ms, "/none"); ok {
		t.Fatal("nonexistent mount point found")
	}
}

func TestParseMountInfoBad(t *testing.T) {
	for _, in := range []string{
		"",
		"22 1 8:1 / / rw",
		"22 1 8:1 / / rw shared:1 ext4 /dev/sda1 rw",
		`22 1 8:1 / /a\04 rw - ext4 /dev/sda1 rw`,
		`22 1 8:1 / /a\999 rw - ext4 /dev/sda1 rw`,
		"22 1 8:1 / / rw shared:1 - ext4",
	} {
		if _, err := ParseMountInfo(strings.NewReader(in)); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}

func TestUnescapeMount(t *testing.T) {
	got, err := unescapeMount(`a\040b\011c\012d\134e`)
	if err != nil || got != "a b\tc\nd\\e" {
		t.Fatalf("%q %v", got, err)
	}
}

// The table of this process is read and parsed (read-only).
func TestReadMountsSelf(t *testing.T) {
	ms, err := ReadMounts("")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := TopMount(ms, "/"); !ok {
		t.Fatal("no root")
	}
}
