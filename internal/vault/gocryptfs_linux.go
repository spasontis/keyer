package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// BackendGocryptfs is the backend name in keyer.json.
const BackendGocryptfs = "gocryptfs"

// CipherDir is the gocryptfs ciphertext directory in the place root.
const CipherDir = "cipher"

// FSTypeGocryptfs is the gocryptfs mount type in mountinfo.
const FSTypeGocryptfs = "fuse.gocryptfs"

// Modes of an empty mount point: closed 0500, 0700 while opening. A mount point
// owned by root with mode 0555 is not possible: fusermount3 requires user
// write permission.
const (
	pointClosedMode os.FileMode = 0o500
	pointOpenMode   os.FileMode = 0o700
)

// maxPassword is the gocryptfs password limit (readpassword: 2048 bytes).
const maxPassword = 2048

// ErrBusy means the mount point is not ready for open: mounted or not empty.
var ErrBusy = errors.New("mount point busy")

// GocryptfsTools holds absolute program paths. An empty path means the program
// was not found: actions using it fail with LookupErr.
type GocryptfsTools struct {
	Gocryptfs  string
	Fusermount string // fusermount3
	LookupErr  error
}

// Gocryptfs is a gocryptfs vault: FUSE without root. The password goes to stdin:
// with a non-terminal stdin gocryptfs reads it from there (readpassword.Once).
// Close is fusermount3 -u, forced close is fusermount3 -u -z.
type Gocryptfs struct {
	spec  Spec
	tools GocryptfsTools

	// MountInfo is the mount table path; empty means /proc/self/mountinfo.
	MountInfo string
	// Env is the program environment; nil means PATH=/usr/bin:/bin and LC_ALL=C.
	// gocryptfs needs PATH to find fusermount3.
	Env []string
	// WaitDelay is the wait for output pipes to close after the program exits:
	// the background gocryptfs process inherits them until redirecting to its log.
	WaitDelay time.Duration
}

// NewGocryptfs checks the place and the program paths.
func NewGocryptfs(spec Spec, tools GocryptfsTools) (*Gocryptfs, error) {
	if spec.Backend != BackendGocryptfs {
		return nil, fmt.Errorf("backend %q is not supported on Linux: only %s", spec.Backend, BackendGocryptfs)
	}
	if spec.Root == "" || !filepath.IsAbs(spec.Root) || filepath.Clean(spec.Root) != spec.Root {
		return nil, fmt.Errorf("place root is not absolute or not clean: %q", spec.Root)
	}
	for _, p := range []string{tools.Gocryptfs, tools.Fusermount} {
		if p != "" && !filepath.IsAbs(p) {
			return nil, fmt.Errorf("vault program path is not absolute: %q", p)
		}
	}
	return &Gocryptfs{spec: spec, tools: tools}, nil
}

// Name is the place name.
func (g *Gocryptfs) Name() string { return g.spec.Place }

// MountPoint is the mount point.
func (g *Gocryptfs) MountPoint() string { return g.spec.MountPoint() }

// real returns the place root without symbolic links. The path does not go
// through FUSE: only the root is resolved, the mount point and ciphertext are
// appended by name, so a hung FUSE does not block the poll.
func (g *Gocryptfs) real() (cipher, mnt string) {
	root := g.spec.Root
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	return filepath.Join(root, CipherDir), filepath.Join(root, MountDir)
}

// fsName is the source in mountinfo: gocryptfs writes the ciphertext
// directory with commas replaced by underscores.
func fsName(cipher string) string { return strings.ReplaceAll(cipher, ",", "_") }

// State reads the mount table. A foreign mount at the mount point or an
// unparsed table yields StateFail.
func (g *Gocryptfs) State(ctx context.Context) (State, error) {
	if err := ctx.Err(); err != nil {
		return StateFail, err
	}
	ms, err := ReadMounts(g.MountInfo)
	if err != nil {
		return StateFail, err
	}
	cipher, mnt := g.real()
	m, ok := TopMount(ms, mnt)
	if !ok {
		return StateClosed, nil
	}
	if m.FSType != FSTypeGocryptfs || m.Source != fsName(cipher) {
		return StateFail, fmt.Errorf("foreign mount at %s: type %s", mnt, m.FSType)
	}
	return StateOpen, nil
}

// checkPoint checks the mount point: a directory, not a link, owned by the user, empty.
func checkPoint(mnt string) error {
	fi, err := os.Lstat(mnt)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory or is a link", ErrBusy, mnt)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%w: %s is owned by another user", ErrBusy, mnt)
	}
	f, err := os.Open(mnt)
	if err != nil {
		return err
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(names) > 0 {
		return fmt.Errorf("%w: closed mount point %s is not empty", ErrBusy, mnt)
	}
	return nil
}

// closedPoint restores mode 0500 on an empty mount point. A mounted mount point
// is left alone: chmod would apply to the vault root.
func (g *Gocryptfs) closedPoint(ctx context.Context) error {
	if st, err := g.State(ctx); err != nil || st != StateClosed {
		return err
	}
	_, mnt := g.real()
	fi, err := os.Lstat(mnt)
	if errors.Is(err, os.ErrNotExist) {
		// No mount point: nothing can be written unencrypted.
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", mnt)
	}
	if fi.Mode().Perm() == pointClosedMode {
		return nil
	}
	return os.Chmod(mnt, pointClosedMode)
}

// CheckClosedPoint checks mode 0500 on an unused mount point. A mounted mount
// point is not checked: its mode is the mode of the vault root.
func (g *Gocryptfs) CheckClosedPoint() error {
	if st, err := g.State(context.Background()); err != nil || st != StateClosed {
		return err
	}
	_, mnt := g.real()
	fi, err := os.Lstat(mnt)
	if err != nil {
		return err
	}
	if fi.Mode().Perm() != pointClosedMode {
		return fmt.Errorf("%w: %s %#o", ErrPointMode, mnt, fi.Mode().Perm())
	}
	return nil
}

func checkPassword(pw []byte) error {
	if len(pw) == 0 || len(pw) > maxPassword || bytes.ContainsAny(pw, "\n\r\x00") {
		return errors.New("vault password is empty, longer than 2048 bytes or contains a newline")
	}
	return nil
}

// Create runs gocryptfs -init. The mount point is created empty with mode 0500.
func (g *Gocryptfs) Create(ctx context.Context, password []byte) error {
	if err := checkPassword(password); err != nil {
		return err
	}
	st, err := g.State(ctx)
	if err != nil {
		return err
	}
	if st != StateClosed {
		return fmt.Errorf("%w: vault is mounted", ErrBusy)
	}
	cipher, mnt := g.real()
	if err := os.Mkdir(cipher, 0o700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		f, err := os.Open(cipher)
		if err != nil {
			return err
		}
		names, _ := f.Readdirnames(1)
		f.Close()
		if len(names) > 0 {
			return fmt.Errorf("container already exists: %s is not empty", cipher)
		}
	}
	if err := os.Mkdir(mnt, pointClosedMode); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkPoint(mnt); err != nil {
		return err
	}
	if err := os.Chmod(mnt, pointClosedMode); err != nil {
		return err
	}
	// gocryptfs prints the master key to stdout; stdout goes to /dev/null,
	// and -q suppresses it entirely.
	if err := g.run(ctx, g.tools.Gocryptfs, []string{"-init", "-q", cipher}, password); err != nil {
		// Only the files created by gocryptfs -init are removed.
		_ = os.Remove(filepath.Join(cipher, "gocryptfs.conf"))
		_ = os.Remove(filepath.Join(cipher, "gocryptfs.diriv"))
		_ = os.Remove(cipher)
		return fmt.Errorf("gocryptfs -init: %w", err)
	}
	return nil
}

// Open mounts the vault. The mount point gets 0700 while mounting; a failed
// mount restores 0500.
func (g *Gocryptfs) Open(ctx context.Context, password []byte) error {
	if err := checkPassword(password); err != nil {
		return err
	}
	st, err := g.State(ctx)
	if err != nil {
		return err
	}
	if st != StateClosed {
		return fmt.Errorf("%w: vault already mounted", ErrBusy)
	}
	cipher, mnt := g.real()
	if fi, err := os.Lstat(filepath.Join(cipher, "gocryptfs.conf")); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("container not found: %s/gocryptfs.conf", cipher)
	}
	if err := checkPoint(mnt); err != nil {
		return err
	}
	if err := os.Chmod(mnt, pointOpenMode); err != nil {
		return err
	}
	rerr := g.run(ctx, g.tools.Gocryptfs, []string{"-q", cipher, mnt}, password)
	st, serr := g.State(context.Background())
	if rerr == nil && serr == nil && st == StateOpen {
		return nil
	}
	if st == StateOpen || st == StateFail {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = g.fusermount(cctx, true)
		cancel()
	}
	_ = g.closedPoint(context.Background())
	if rerr != nil {
		return fmt.Errorf("gocryptfs: %w", rerr)
	}
	if serr != nil {
		return serr
	}
	return errors.New("gocryptfs exited, but the mount point is not mounted")
}

// Close runs fusermount3 -u; force runs fusermount3 -u -z (lazy: the mount point
// detaches at once, files are released after holders close them).
// Not mounted means success.
func (g *Gocryptfs) Close(ctx context.Context, force bool) error {
	st, serr := g.State(ctx)
	if serr == nil && st == StateClosed {
		return g.closedPoint(ctx)
	}
	// A foreign mount at the mount point or an unparsed table is also unmounted:
	// fusermount3 only detaches mounts of this user.
	err := g.fusermount(ctx, force)
	if st2, e := g.State(ctx); e == nil && st2 == StateClosed {
		return g.closedPoint(ctx)
	}
	if err == nil {
		err = errors.New("mount point is still mounted")
	}
	return err
}

func (g *Gocryptfs) fusermount(ctx context.Context, force bool) error {
	_, mnt := g.real()
	args := []string{"-u", mnt}
	if force {
		args = []string{"-u", "-z", mnt}
	}
	return g.run(ctx, g.tools.Fusermount, args, nil)
}

// Probe checks that the programs are present, /dev/fuse exists and gocryptfs
// answers -version.
func (g *Gocryptfs) Probe(ctx context.Context) error {
	var errs []error
	if g.tools.Gocryptfs == "" || g.tools.Fusermount == "" {
		if g.tools.LookupErr != nil {
			return g.tools.LookupErr
		}
		return errors.New("vault program not found")
	}
	for _, p := range []string{g.tools.Gocryptfs, g.tools.Fusermount} {
		if fi, err := os.Stat(p); err != nil {
			errs = append(errs, err)
		} else if fi.Mode().Perm()&0o111 == 0 || !fi.Mode().IsRegular() {
			errs = append(errs, fmt.Errorf("%s is not an executable file", p))
		}
	}
	if _, err := os.Stat("/dev/fuse"); err != nil {
		errs = append(errs, fmt.Errorf("FUSE: %w", err))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(pctx, g.tools.Gocryptfs, "-version")
	cmd.Env = g.env()
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("gocryptfs -version: %w", err)
	}
	if !bytes.HasPrefix(out, []byte("gocryptfs ")) {
		return errors.New("gocryptfs -version: response not parsed")
	}
	return nil
}

func (g *Gocryptfs) env() []string {
	if g.Env != nil {
		return g.Env
	}
	return []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
}

// run starts a program without a shell. The password, if any, is sent as a line
// into a stdin pipe written before start and closed on this side: it is absent
// from arguments, environment and files. stdout is /dev/null.
func (g *Gocryptfs) run(ctx context.Context, path string, args []string, password []byte) error {
	if path == "" {
		if g.tools.LookupErr != nil {
			return g.tools.LookupErr
		}
		return errors.New("vault program not found")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("program path is not absolute: %q", path)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = g.env()
	cmd.Stdout = nil
	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, n: 2048}
	cmd.WaitDelay = g.WaitDelay
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 3 * time.Second
	}
	if password != nil {
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		// The password is shorter than the pipe buffer (64 KiB): the write does not block.
		line := make([]byte, len(password)+1)
		copy(line, password)
		line[len(password)] = '\n'
		_, werr := w.Write(line)
		wipeBytes(line)
		cerr := w.Close()
		if werr != nil || cerr != nil {
			r.Close()
			return errors.Join(werr, cerr)
		}
		cmd.Stdin = r
		defer r.Close()
	}
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		// The program exited with code 0, but a background child still holds stderr.
		err = nil
	}
	if ctx.Err() != nil && err != nil {
		return fmt.Errorf("%s: timed out: %w", filepath.Base(path), ctx.Err())
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		if msg != "" {
			return fmt.Errorf("%s: %w: %s", filepath.Base(path), err, msg)
		}
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	n := len(p)
	if l.n > 0 {
		q := p
		if len(q) > l.n {
			q = q[:l.n]
		}
		l.n -= len(q)
		_, _ = l.w.Write(q)
	}
	return n, nil
}
