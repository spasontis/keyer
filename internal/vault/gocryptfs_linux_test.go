package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fake gocryptfs and fusermount3 are shell scripts in t.TempDir().
// A "mount" is a line in the fake mountinfo table.

const testPW = "pw-TEST-0123456789abcdefghijklmnopqrstuvwxy"

const fakeGocryptfs = `#!/bin/sh
echo "gocryptfs $*" >> "$D/log"
case "$1" in
-version) echo "gocryptfs v2.4.0; go-fuse v2.4.2"; exit 0 ;;
-init)
	read -r p
	[ "$p" = "$PW" ] || { echo "password mismatch" >&2; exit 9; }
	[ -e "$D/initfail" ] && { : > "$3/gocryptfs.conf"; echo "init failed" >&2; exit 7; }
	: > "$3/gocryptfs.conf"; : > "$3/gocryptfs.diriv"; exit 0 ;;
-q)
	read -r p
	[ "$p" = "$PW" ] || { echo "Password incorrect." >&2; exit 12; }
	[ "$(stat -c %a "$3")" = 700 ] || { echo "mount point mode $(stat -c %a "$3")" >&2; exit 20; }
	[ -e "$D/nomount" ] && exit 0
	echo "200 1 0:77 / $3 rw,nosuid,nodev,relatime shared:9 - fuse.gocryptfs $2 rw,user_id=1000,group_id=1000" >> "$D/mountinfo"
	exit 0 ;;
esac
exit 2
`

const fakeFusermount = `#!/bin/sh
echo "fusermount3 $*" >> "$D/log"
if [ "$2" = "-z" ]; then mnt="$3"; else
	mnt="$2"
	[ -e "$D/busy" ] && { echo "fusermount3: failed to unmount $mnt: Device or resource busy" >&2; exit 1; }
fi
grep -q " $mnt " "$D/mountinfo" || { echo "fusermount3: entry for $mnt not found" >&2; exit 1; }
grep -v " $mnt " "$D/mountinfo" > "$D/mountinfo.tmp"; mv "$D/mountinfo.tmp" "$D/mountinfo"
`

type gcEnv struct {
	d string
	g *Gocryptfs
}

func newGC(t *testing.T) *gcEnv {
	t.Helper()
	d := t.TempDir()
	// The fake vault lives only in the OS temp directory.
	if !strings.HasPrefix(d, os.TempDir()+string(filepath.Separator)) {
		t.Fatalf("test directory outside the temp directory: %s", d)
	}
	head := fmt.Sprintf("D=%q\nPW=%q\n", d, testPW)
	write := func(name, body string) string {
		p := filepath.Join(d, name)
		body = strings.Replace(body, "#!/bin/sh\n", "#!/bin/sh\n"+head, 1)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	gc := write("gocryptfs", fakeGocryptfs)
	fm := write("fusermount3", fakeFusermount)
	if err := os.WriteFile(filepath.Join(d, "mountinfo"), []byte("22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(d, "place")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	g, err := NewGocryptfs(Spec{Place: "place", Root: root, Backend: BackendGocryptfs}, GocryptfsTools{Gocryptfs: gc, Fusermount: fm})
	if err != nil {
		t.Fatal(err)
	}
	g.MountInfo = filepath.Join(d, "mountinfo")
	return &gcEnv{d: d, g: g}
}

func (e *gcEnv) log(t *testing.T) string {
	b, _ := os.ReadFile(filepath.Join(e.d, "log"))
	return string(b)
}

func (e *gcEnv) touch(t *testing.T, name string) {
	if err := os.WriteFile(filepath.Join(e.d, name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mode(t *testing.T, p string) os.FileMode {
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func (e *gcEnv) state(t *testing.T) State {
	st, err := e.g.State(context.Background())
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	return st
}

func TestGocryptfsCycle(t *testing.T) {
	e := newGC(t)
	ctx := context.Background()
	mnt := e.g.MountPoint()
	if err := e.g.Create(ctx, []byte(testPW)); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, filepath.Join(e.g.spec.Root, CipherDir)); m != 0o700 {
		t.Fatalf("cipher mode %o", m)
	}
	if m := mode(t, mnt); m != 0o500 {
		t.Fatalf("closed mount point mode %o", m)
	}
	if e.state(t) != StateClosed {
		t.Fatal("not LOCKED after Create")
	}
	if err := e.g.Open(ctx, []byte(testPW)); err != nil {
		t.Fatal(err)
	}
	if e.state(t) != StateOpen {
		t.Fatal("not OPEN after Open")
	}
	if err := e.g.Open(ctx, []byte(testPW)); !errors.Is(err, ErrBusy) {
		t.Fatalf("second open: %v", err)
	}
	if err := e.g.Close(ctx, false); err != nil {
		t.Fatal(err)
	}
	if e.state(t) != StateClosed {
		t.Fatal("not LOCKED after Close")
	}
	if m := mode(t, mnt); m != 0o500 {
		t.Fatalf("mount point mode after close %o", m)
	}
	if err := e.g.Close(ctx, false); err != nil {
		t.Fatalf("closing a closed vault: %v", err)
	}
	log := e.log(t)
	if strings.Contains(log, testPW) {
		t.Fatal("password in program arguments")
	}
	for _, want := range []string{"gocryptfs -init -q " + filepath.Join(e.g.spec.Root, CipherDir), "gocryptfs -q ", "fusermount3 -u " + mnt} {
		if !strings.Contains(log, want) {
			t.Fatalf("no call %q in\n%s", want, log)
		}
	}
	if n := strings.Count(log, "fusermount3"); n != 1 {
		t.Fatalf("fusermount3 calls %d: closed vault unmounted again", n)
	}
}

func TestGocryptfsWrongPassword(t *testing.T) {
	e := newGC(t)
	ctx := context.Background()
	if err := e.g.Create(ctx, []byte(testPW)); err != nil {
		t.Fatal(err)
	}
	err := e.g.Open(ctx, []byte("pw-WRONG-0123456789abcdefghijklmnopqrstuvw"))
	if err == nil || !strings.Contains(err.Error(), "Password incorrect") {
		t.Fatalf("error %v", err)
	}
	if e.state(t) != StateClosed || mode(t, e.g.MountPoint()) != 0o500 {
		t.Fatal("mount point not closed after refusal")
	}
}

func TestGocryptfsNoMountAfterSuccess(t *testing.T) {
	e := newGC(t)
	ctx := context.Background()
	if err := e.g.Create(ctx, []byte(testPW)); err != nil {
		t.Fatal(err)
	}
	e.touch(t, "nomount")
	if err := e.g.Open(ctx, []byte(testPW)); err == nil {
		t.Fatal("open without mount accepted")
	}
	if mode(t, e.g.MountPoint()) != 0o500 {
		t.Fatal("mount point mode not restored")
	}
}

func TestGocryptfsBusyForce(t *testing.T) {
	e := newGC(t)
	ctx := context.Background()
	if err := e.g.Create(ctx, []byte(testPW)); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Open(ctx, []byte(testPW)); err != nil {
		t.Fatal(err)
	}
	e.touch(t, "busy")
	if err := e.g.Close(ctx, false); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("busy vault: %v", err)
	}
	if e.state(t) != StateOpen {
		t.Fatal("busy vault not open")
	}
	if err := e.g.Close(ctx, true); err != nil {
		t.Fatal(err)
	}
	if e.state(t) != StateClosed || mode(t, e.g.MountPoint()) != 0o500 {
		t.Fatal("not LOCKED after forced close")
	}
	if !strings.Contains(e.log(t), "fusermount3 -u -z "+e.g.MountPoint()) {
		t.Fatal("no fusermount3 -u -z")
	}
}

func TestGocryptfsRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("mount point not empty", func(t *testing.T) {
		e := newGC(t)
		if err := e.g.Create(ctx, []byte(testPW)); err != nil {
			t.Fatal(err)
		}
		mnt := e.g.MountPoint()
		_ = os.Chmod(mnt, 0o700)
		if err := os.WriteFile(filepath.Join(mnt, "profile"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := e.g.Open(ctx, []byte(testPW)); !errors.Is(err, ErrBusy) {
			t.Fatalf("error %v", err)
		}
		if strings.Contains(e.log(t), "gocryptfs -q") {
			t.Fatal("mount into a non-empty mount point")
		}
	})
	t.Run("mount point is a link", func(t *testing.T) {
		e := newGC(t)
		if err := e.g.Create(ctx, []byte(testPW)); err != nil {
			t.Fatal(err)
		}
		mnt := e.g.MountPoint()
		if err := os.Remove(mnt); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(e.d, mnt); err != nil {
			t.Fatal(err)
		}
		if err := e.g.Open(ctx, []byte(testPW)); !errors.Is(err, ErrBusy) {
			t.Fatalf("error %v", err)
		}
	})
	t.Run("container already exists", func(t *testing.T) {
		e := newGC(t)
		if err := e.g.Create(ctx, []byte(testPW)); err != nil {
			t.Fatal(err)
		}
		if err := e.g.Create(ctx, []byte(testPW)); err == nil {
			t.Fatal("second create accepted")
		}
	})
	t.Run("init failure removes files", func(t *testing.T) {
		e := newGC(t)
		e.touch(t, "initfail")
		if err := e.g.Create(ctx, []byte(testPW)); err == nil {
			t.Fatal("init failure not detected")
		}
		if _, err := os.Stat(filepath.Join(e.g.spec.Root, CipherDir)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cipher left behind: %v", err)
		}
		os.Remove(filepath.Join(e.d, "initfail"))
		if err := e.g.Create(ctx, []byte(testPW)); err != nil {
			t.Fatalf("retry after failure: %v", err)
		}
	})
	t.Run("password with newline", func(t *testing.T) {
		e := newGC(t)
		if err := e.g.Create(ctx, []byte("a\nb")); err == nil {
			t.Fatal("accepted")
		}
		if err := e.g.Open(ctx, nil); err == nil {
			t.Fatal("empty accepted")
		}
	})
	t.Run("no container", func(t *testing.T) {
		e := newGC(t)
		if err := os.Mkdir(e.g.MountPoint(), 0o500); err != nil {
			t.Fatal(err)
		}
		if err := e.g.Open(ctx, []byte(testPW)); err == nil {
			t.Fatal("open without container accepted")
		}
	})
}

// A foreign mount at the mount point is FAILED; close removes it.
func TestGocryptfsForeignMount(t *testing.T) {
	e := newGC(t)
	ctx := context.Background()
	if err := e.g.Create(ctx, []byte(testPW)); err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf("300 22 0:88 / %s rw - fuse.sshfs host:/x rw\n", e.g.MountPoint())
	f, _ := os.OpenFile(e.g.MountInfo, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(line)
	f.Close()
	st, err := e.g.State(ctx)
	if st != StateFail || err == nil {
		t.Fatalf("foreign mount: %v %v", st, err)
	}
	if err := e.g.Open(ctx, []byte(testPW)); err == nil {
		t.Fatal("open over a foreign mount")
	}
	if err := e.g.Close(ctx, false); err != nil {
		t.Fatal(err)
	}
	if e.state(t) != StateClosed {
		t.Fatal("foreign mount not removed")
	}
}

func TestGocryptfsMountInfoError(t *testing.T) {
	e := newGC(t)
	e.g.MountInfo = filepath.Join(e.d, "none")
	st, err := e.g.State(context.Background())
	if st != StateFail || err == nil {
		t.Fatalf("%v %v", st, err)
	}
}

func TestGocryptfsProbe(t *testing.T) {
	e := newGC(t)
	err := e.g.Probe(context.Background())
	if _, ferr := os.Stat("/dev/fuse"); ferr != nil {
		if err == nil {
			t.Fatal("check passed without /dev/fuse")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestGocryptfsMissingTools(t *testing.T) {
	root := filepath.Join(t.TempDir(), "place")
	lookup := errors.New("gocryptfs not found")
	g, err := NewGocryptfs(Spec{Place: "place", Root: root, Backend: BackendGocryptfs}, GocryptfsTools{LookupErr: lookup})
	if err != nil {
		t.Fatal(err)
	}
	g.MountInfo = filepath.Join(t.TempDir(), "mi")
	os.WriteFile(g.MountInfo, []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), 0o600)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := g.Create(context.Background(), []byte(testPW)); !errors.Is(err, lookup) {
		t.Fatalf("Create: %v", err)
	}
	if err := g.Probe(context.Background()); !errors.Is(err, lookup) {
		t.Fatalf("Probe: %v", err)
	}
	if st, err := g.State(context.Background()); err != nil || st != StateClosed {
		t.Fatalf("State without programs: %v %v", st, err)
	}
}

func TestNewGocryptfsRefusals(t *testing.T) {
	for _, c := range []struct {
		spec  Spec
		tools GocryptfsTools
	}{
		{Spec{Root: "/x/place", Backend: "sparsebundle"}, GocryptfsTools{}},
		{Spec{Root: "x/place", Backend: BackendGocryptfs}, GocryptfsTools{}},
		{Spec{Root: "/x/../place", Backend: BackendGocryptfs}, GocryptfsTools{}},
		{Spec{Root: "/x/place", Backend: BackendGocryptfs}, GocryptfsTools{Gocryptfs: "gocryptfs"}},
	} {
		if _, err := NewGocryptfs(c.spec, c.tools); err == nil {
			t.Fatalf("accepted %+v %+v", c.spec, c.tools)
		}
	}
}
