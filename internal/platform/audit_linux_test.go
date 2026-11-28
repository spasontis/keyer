package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func mkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Fake sysfs tree: an unencrypted disk partition, LVM on dm-crypt, zram.
func TestCryptBacked(t *testing.T) {
	d := t.TempDir()
	disk := filepath.Join(d, "devices", "nvme0n1")
	part := filepath.Join(disk, "nvme0n1p2")
	crypt := filepath.Join(d, "devices", "virtual", "block", "dm-0")
	lvm := filepath.Join(d, "devices", "virtual", "block", "dm-1")
	zram := filepath.Join(d, "devices", "virtual", "block", "zram0")
	mkdirs(t, part, filepath.Join(crypt, "dm"), filepath.Join(crypt, "slaves"),
		filepath.Join(lvm, "dm"), filepath.Join(lvm, "slaves"), zram)
	write(t, filepath.Join(part, "partition"), "2\n")
	write(t, filepath.Join(crypt, "dm", "uuid"), "CRYPT-LUKS2-0123-x\n")
	write(t, filepath.Join(lvm, "dm", "uuid"), "LVM-abc\n")
	if err := os.Symlink(part, filepath.Join(crypt, "slaves", "nvme0n1p2")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(crypt, filepath.Join(lvm, "slaves", "dm-0")); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]bool{part: false, disk: false, crypt: true, lvm: true, zram: true} {
		got, err := cryptBacked(dir, 0)
		if err != nil || got != want {
			t.Errorf("%s: %v %v, expected %v", filepath.Base(dir), got, err, want)
		}
	}
}

// Full path: a swap file in a temp directory, its device in a fake sysfs,
// first an unencrypted partition, then dm-crypt.
func TestSwapsAndAudit(t *testing.T) {
	d := t.TempDir()
	swapFile := filepath.Join(d, "swap file")
	write(t, swapFile, "")
	var st unix.Stat_t
	if err := unix.Stat(swapFile, &st); err != nil {
		t.Fatal(err)
	}
	if unix.Major(st.Dev) == 0 {
		t.Skip("temp directory on a file system without a block device")
	}
	sys := filepath.Join(d, "sys")
	plain := filepath.Join(sys, "devices", "sda", "sda1")
	crypt := filepath.Join(sys, "devices", "virtual", "block", "dm-3")
	mkdirs(t, plain, filepath.Join(sys, "dev", "block"), filepath.Join(crypt, "dm"))
	write(t, filepath.Join(plain, "partition"), "1\n")
	write(t, filepath.Join(crypt, "dm", "uuid"), "CRYPT-PLAIN-swap\n")
	link := filepath.Join(sys, "dev", "block", fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev)))
	swaps := filepath.Join(d, "swaps")
	write(t, swaps, "Filename\tType\tSize\tUsed\tPriority\n"+strings.ReplaceAll(swapFile, " ", `\040`)+"\tfile\t8\t0\t-1\n")
	power := filepath.Join(d, "power")
	mkdirs(t, power)
	write(t, filepath.Join(power, "state"), "freeze mem disk\n")
	write(t, filepath.Join(power, "disk"), "[platform] shutdown reboot\n")
	defer func(a, b, c, e string) { procSwaps, sysRoot, sysPowerSt, sysPowerDisk = a, b, c, e }(procSwaps, sysRoot, sysPowerSt, sysPowerDisk)
	procSwaps, sysRoot = swaps, sys
	sysPowerSt, sysPowerDisk = filepath.Join(power, "state"), filepath.Join(power, "disk")

	find := func(fs []Finding, what string) Finding {
		for _, f := range fs {
			if strings.HasPrefix(f.What, what) {
				return f
			}
		}
		t.Fatalf("no check %q", what)
		return Finding{}
	}

	if err := os.Symlink(plain, link); err != nil {
		t.Fatal(err)
	}
	ss, err := Swaps()
	if err != nil || len(ss) != 1 || ss[0].Name != swapFile || ss[0].Encrypted || ss[0].Err != nil {
		t.Fatalf("%+v %v", ss, err)
	}
	fs := linuxPlatform{}.Audit(context.Background())
	if find(fs, "swap").Err == nil {
		t.Fatal("unencrypted swap did not yield an error")
	}
	if find(fs, "hibernation").Err == nil {
		t.Fatal("hibernation to unencrypted swap did not yield an error")
	}

	os.Remove(link)
	if err := os.Symlink(crypt, link); err != nil {
		t.Fatal(err)
	}
	fs = linuxPlatform{}.Audit(context.Background())
	if f := find(fs, "swap"); f.Err != nil {
		t.Fatalf("swap on dm-crypt: %v", f.Err)
	}
	if f := find(fs, "hibernation"); f.Err != nil {
		t.Fatalf("hibernation: %v", f.Err)
	}

	write(t, filepath.Join(power, "disk"), "[disabled]\n")
	if ok, mode := Hibernation(); ok || mode != "disabled" {
		t.Fatalf("hibernation %v %q", ok, mode)
	}
}
