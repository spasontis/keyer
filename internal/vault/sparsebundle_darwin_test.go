//go:build darwin

package vault

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeHdiutil is a fake hdiutil in the test directory: it writes arguments to
// calls, stdin to stdin-<command>, and prints the info.plist file on info.
func fakeHdiutil(t *testing.T) (path, dir string) {
	t.Helper()
	dir = t.TempDir()
	path = filepath.Join(dir, "hdiutil")
	script := `#!/bin/sh
d='` + dir + `'
echo "$*" >> "$d/calls"
case "$1" in
info) cat "$d/info.plist" ;;
create|attach) cat > "$d/stdin-$1" ;;
detach) [ -f "$d/detach-fail" ] && { echo 'hdiutil: couldn'"'"'t unmount - Resource busy' >&2; exit 16; } ;;
esac
exit 0
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	setInfo(t, dir, "")
	return path, dir
}

func setInfo(t *testing.T, dir, images string) {
	t.Helper()
	body := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>images</key><array>` + images + `</array></dict></plist>`
	if err := os.WriteFile(filepath.Join(dir, "info.plist"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func imageXML(path, mount string) string {
	s := `<dict><key>image-encrypted</key><true/><key>image-path</key><string>` + path + `</string><key>system-entities</key><array>` +
		`<dict><key>dev-entry</key><string>/dev/disk9</string></dict>`
	if mount != "" {
		s += `<dict><key>dev-entry</key><string>/dev/disk10s1</string><key>mount-point</key><string>` + mount + `</string></dict>`
	}
	return s + `</array></dict>`
}

func newTestBundle(t *testing.T) (*Sparsebundle, string) {
	t.Helper()
	h, dir := fakeHdiutil(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSparsebundle(Spec{Place: "work", Root: filepath.Join(root, "work"), Backend: BackendSparsebundle})
	if err != nil {
		t.Fatal(err)
	}
	s.Hdiutil = h
	return s, dir
}

func calls(t *testing.T, dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, "calls"))
	return string(b)
}

func TestSparsebundleCreate(t *testing.T) {
	s, dir := newTestBundle(t)
	ctx := context.Background()
	pw := []byte("backend-pw-43-chars-base64url-AAAAAAAAAAAAA")
	if err := s.Create(ctx, pw); err != nil {
		t.Fatal(err)
	}
	in, _ := os.ReadFile(filepath.Join(dir, "stdin-create"))
	if !bytes.Equal(in, append(append([]byte(nil), pw...), 0)) {
		t.Fatalf("stdin create: %q", in)
	}
	if strings.Contains(calls(t, dir), string(pw)) {
		t.Fatal("password in arguments")
	}
	fi, err := os.Stat(s.MountPoint())
	if err != nil || fi.Mode().Perm() != closedMode {
		t.Fatalf("mount point: %v %v", fi, err)
	}
	if err := os.Mkdir(s.Bundle(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, pw); err == nil {
		t.Fatal("second create accepted")
	}
}

func TestSparsebundleState(t *testing.T) {
	s, dir := newTestBundle(t)
	ctx := context.Background()
	if st, err := s.State(ctx); st != StateClosed || err != nil {
		t.Fatalf("no mount point: %v %v", st, err)
	}
	if err := s.Close(ctx, false); err != nil {
		t.Fatalf("close without mount point: %v", err)
	}
	if err := os.MkdirAll(s.spec.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureMountDir(s.MountPoint()); err != nil {
		t.Fatal(err)
	}
	if st, err := s.State(ctx); st != StateClosed || err != nil {
		t.Fatalf("not attached: %v %v", st, err)
	}
	// Image opened outside the mount point, for example in Finder: FAILED, close detaches it.
	setInfo(t, dir, imageXML(s.Bundle(), "/Volumes/keyer-work"))
	if st, err := s.State(ctx); st != StateFail || err == nil {
		t.Fatalf("outside the mount point: %v %v", st, err)
	}
	if err := s.Close(ctx, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(calls(t, dir), "detach -quiet /dev/disk9\n") {
		t.Fatalf("detach: %s", calls(t, dir))
	}
	// info lists the mount point, statfs sees no mount: FAILED.
	setInfo(t, dir, imageXML(s.Bundle(), s.MountPoint()))
	if st, _ := s.State(ctx); st != StateFail {
		t.Fatalf("without statfs: %v", st)
	}
	if err := os.WriteFile(filepath.Join(dir, "detach-fail"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(ctx, true); err == nil || !strings.Contains(err.Error(), "Resource busy") {
		t.Fatalf("busy: %v", err)
	}
	if !strings.Contains(calls(t, dir), "detach -quiet -force /dev/disk9\n") {
		t.Fatalf("detach -force: %s", calls(t, dir))
	}
	// An info error is FAILED.
	if err := os.WriteFile(filepath.Join(dir, "info.plist"), []byte("<html/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := s.State(ctx); st != StateFail || err == nil {
		t.Fatalf("info not parsed: %v %v", st, err)
	}
}

func TestSparsebundleOpenFailsClosed(t *testing.T) {
	s, dir := newTestBundle(t)
	ctx := context.Background()
	pw := []byte("pw")
	if err := s.Create(ctx, pw); err != nil {
		t.Fatal(err)
	}
	if err := s.Open(ctx, pw); err == nil {
		t.Fatal("opened without a disk image")
	}
	if err := os.Mkdir(s.Bundle(), 0o700); err != nil {
		t.Fatal(err)
	}
	// The fake attach mounts nothing: open fails, the mount point
	// is 0500 again.
	if err := s.Open(ctx, pw); err == nil {
		t.Fatal("opened without a mount")
	}
	in, _ := os.ReadFile(filepath.Join(dir, "stdin-attach"))
	if !bytes.Equal(in, []byte("pw\x00")) {
		t.Fatalf("stdin attach: %q", in)
	}
	if fi, _ := os.Stat(s.MountPoint()); fi.Mode().Perm() != closedMode {
		t.Fatalf("mount point %v", fi.Mode())
	}
	// A file in the closed mount point: no attach.
	if err := os.Chmod(s.MountPoint(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.MountPoint(), "unencrypted"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before := strings.Count(calls(t, dir), "attach")
	if err := s.Open(ctx, pw); err == nil || !strings.Contains(err.Error(), "has files") {
		t.Fatalf("non-empty mount point: %v", err)
	}
	if strings.Count(calls(t, dir), "attach") != before {
		t.Fatal("attach with a non-empty mount point")
	}
	// Image already attached: no second attach.
	if err := os.Chmod(s.MountPoint(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.MountPoint(), "unencrypted")); err != nil {
		t.Fatal(err)
	}
	setInfo(t, dir, imageXML(s.Bundle(), "/Volumes/keyer-work"))
	if err := s.Open(ctx, pw); err == nil {
		t.Fatal("attached image attached again")
	}
}

func TestNewSparsebundleRejects(t *testing.T) {
	for _, spec := range []Spec{
		{Root: "relative"},
		{Root: "/a/../b"},
		{Root: "/a", Backend: "gocryptfs"},
	} {
		if _, err := NewSparsebundle(spec); err == nil {
			t.Errorf("%+v accepted", spec)
		}
	}
}

func TestCheckTopRefuses(t *testing.T) {
	const bundle, mount = "/r/work/cipher.sparsebundle", "/r/work/mnt"
	own := Image{Path: bundle, Disk: "/dev/disk4", Mounts: []string{mount}, MountDevs: []string{"/dev/disk4s1"}, Encrypted: true}
	plain := Image{Path: "/tmp/plain.sparsebundle", Disk: "/dev/disk6", Mounts: []string{mount}, MountDevs: []string{"/dev/disk6s1"}}
	mi := MountInfo{Mounted: true, FSType: "apfs", From: "/dev/disk4s1"}
	for name, c := range map[string]struct {
		at   []Image
		mi   MountInfo
		want string
	}{
		"plain image stacked on the vault":  {[]Image{own, plain}, MountInfo{Mounted: true, From: "/dev/disk6s1"}, "2 disk images"},
		"foreign image alone":               {[]Image{plain}, MountInfo{Mounted: true, From: "/dev/disk6s1"}, "foreign disk image"},
		"another file system on top":        {[]Image{own}, MountInfo{Mounted: true, From: "/dev/disk7s1"}, "not from the vault image partition"},
		"vault image without its partition": {[]Image{{Path: bundle, Disk: "/dev/disk4", Mounts: []string{mount}, Encrypted: true}}, mi, "not from the vault image partition"},
		"no image":                          {nil, mi, "0 disk images"},
	} {
		st, err := checkTop(c.at, c.mi, bundle, mount)
		if st != StateFail || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v %v", name, st, err)
		}
	}
}
