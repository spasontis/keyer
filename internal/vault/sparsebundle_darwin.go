//go:build darwin

package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spasontis/keyer/internal/secret"
)

// Sparsebundle backend.
const (
	BackendSparsebundle = "sparsebundle"
	BundleName          = "cipher.sparsebundle"
	HdiutilPath         = "/usr/bin/hdiutil"
	// NeverIndex is a volume root marker: Spotlight does not index the volume.
	NeverIndex = ".metadata_never_index"
)

// cleanupTimeout is the detach timeout after a failed open.
const cleanupTimeout = 15 * time.Second

// Sparsebundle is a vault in an encrypted hdiutil disk image (AES-256, APFS).
// Administrator rights are not required. The password goes to hdiutil stdin
// (-stdinpass) through an os.Pipe without intermediate Go buffers; arguments
// and environment do not contain the password.
type Sparsebundle struct {
	spec   Spec
	bundle string
	mount  string
	// Hdiutil is the absolute hdiutil path; tests substitute their own.
	Hdiutil string
}

var (
	_ Vault  = (*Sparsebundle)(nil)
	_ Prober = (*Sparsebundle)(nil)
)

// NewSparsebundle returns the vault of a place. Nothing is created on disk.
func NewSparsebundle(spec Spec) (*Sparsebundle, error) {
	if spec.Root == "" || !filepath.IsAbs(spec.Root) || filepath.Clean(spec.Root) != spec.Root {
		return nil, fmt.Errorf("place root is not absolute or not clean: %q", spec.Root)
	}
	if spec.Backend != "" && spec.Backend != BackendSparsebundle {
		return nil, fmt.Errorf("backend %q is not supported on macOS", spec.Backend)
	}
	return &Sparsebundle{
		spec:    spec,
		bundle:  filepath.Join(spec.Root, BundleName),
		mount:   spec.MountPoint(),
		Hdiutil: HdiutilPath,
	}, nil
}

func (s *Sparsebundle) Name() string       { return s.spec.Place }
func (s *Sparsebundle) MountPoint() string { return s.mount }

// Bundle is the disk image path.
func (s *Sparsebundle) Bundle() string { return s.bundle }

// Probe checks that hdiutil is present and answers info.
func (s *Sparsebundle) Probe(ctx context.Context) error {
	if _, err := s.info(ctx); err != nil {
		return err
	}
	return nil
}

// hdiutil runs the program. pw is the password for -stdinpass or nil; the
// NUL-terminated password copy lives in a locked buffer and is zeroed.
func (s *Sparsebundle) hdiutil(ctx context.Context, args []string, pw []byte) ([]byte, error) {
	if !filepath.IsAbs(s.Hdiutil) {
		return nil, fmt.Errorf("hdiutil path is not absolute: %q", s.Hdiutil)
	}
	cmd := exec.CommandContext(ctx, s.Hdiutil, args...)
	cmd.Env = hdiutilEnv()
	out := &capBuf{max: maxPlistSize}
	errb := &capBuf{max: 1024}
	cmd.Stdout = out
	cmd.Stderr = errb
	if pw != nil {
		in := secret.New(len(pw) + 1)
		defer in.Destroy()
		n, err := StdinPass(in.Bytes(), pw)
		if err != nil {
			return nil, err
		}
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		// The password is shorter than the pipe buffer (PIPE_BUF): the write does not wait for a reader.
		_, werr := w.Write(in.Bytes()[:n])
		cerr := w.Close()
		if werr != nil || cerr != nil {
			r.Close()
			return nil, fmt.Errorf("password pipe: %v", errors.Join(werr, cerr))
		}
		cmd.Stdin = r
		defer r.Close()
	}
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("hdiutil %s: %w", args[0], ctx.Err())
	}
	if err != nil {
		msg := strings.TrimSpace(errb.b.String())
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		return nil, fmt.Errorf("hdiutil %s: %w: %s", args[0], err, msg)
	}
	if out.over {
		return nil, fmt.Errorf("hdiutil %s: output larger than %d bytes", args[0], maxPlistSize)
	}
	return out.b.Bytes(), nil
}

// hdiutilEnv is the process environment with LC_ALL=C for message parsing.
func hdiutilEnv() []string {
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "LC_ALL=") {
			env = append(env, e)
		}
	}
	return append(env, "LC_ALL=C")
}

type capBuf struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (c *capBuf) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.max - c.b.Len(); room < len(p) {
		c.over = true
		if room < 0 {
			room = 0
		}
		p = p[:room]
	}
	c.b.Write(p)
	return n, nil
}

// info returns the attached disk images of this vault.
func (s *Sparsebundle) info(ctx context.Context) ([]Image, error) {
	out, err := s.hdiutil(ctx, InfoArgs(), nil)
	if err != nil {
		return nil, err
	}
	v, err := ParsePlist(bytes.NewReader(out))
	if err != nil {
		return nil, err
	}
	imgs, err := ParseInfo(v)
	if err != nil {
		return nil, err
	}
	return MatchImages(imgs, s.bundle, s.mount, canonPath), nil
}

// State is Open when the vault image (this bundle path, encrypted) is attached
// and mounted at the mount point and statfs confirms an apfs or hfs volume of
// this user. Closed: the image is not attached and the mount point is not
// mounted. Otherwise Fail: the image is attached outside the mount point (for
// example, opened in Finder), a foreign mount is there, or the image mounted
// there is another or an unencrypted one.
func (s *Sparsebundle) State(ctx context.Context) (State, error) {
	imgs, err := s.info(ctx)
	if err != nil {
		return StateFail, err
	}
	mi, err := Statfs(s.mount)
	if err != nil {
		if len(imgs) == 0 && errors.Is(err, os.ErrNotExist) {
			return StateClosed, nil // no mount point: the place is not fully created
		}
		return StateFail, err
	}
	if len(imgs) == 0 {
		if mi.Mounted {
			return StateFail, fmt.Errorf("%s: mounted, but not from the vault disk image (%s)", s.mount, mi.From)
		}
		return StateClosed, nil
	}
	var at []Image
	for _, img := range imgs {
		if img.MountedAt(s.mount, canonPath) {
			at = append(at, img)
		}
	}
	if len(at) == 0 || !mi.Mounted {
		return StateFail, fmt.Errorf("disk image %s attached outside the mount point %s", s.bundle, s.mount)
	}
	return checkTop(at, mi, s.bundle, s.mount)
}

// checkTop decides Open for the images hdiutil lists at the mount point and
// the file system statfs sees there: exactly one image, the vault image
// (CheckOwn), and its partition is the mounted device. A second mount on
// top of the vault would otherwise pass as the vault while clients write
// to it.
func checkTop(at []Image, mi MountInfo, bundle, mount string) (State, error) {
	if len(at) != 1 {
		return StateFail, fmt.Errorf("%d disk images mounted at %s", len(at), mount)
	}
	if err := at[0].CheckOwn(bundle, canonPath); err != nil {
		return StateFail, err
	}
	if dev := at[0].DevAt(mount, canonPath); dev == "" || dev != mi.From {
		return StateFail, fmt.Errorf("%s: mounted from %s, not from the vault image partition %s", mount, mi.From, dev)
	}
	if err := checkMounted(mount); err != nil {
		return StateFail, err
	}
	return StateOpen, nil
}

// Create creates a new disk image and a closed mount point. An existing image is refused.
func (s *Sparsebundle) Create(ctx context.Context, password []byte) error {
	if err := os.MkdirAll(s.spec.Root, 0o700); err != nil {
		return err
	}
	if _, err := os.Lstat(s.bundle); err == nil {
		return fmt.Errorf("disk image already exists: %s", s.bundle)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := ensureMountDir(s.mount); err != nil {
		return err
	}
	args := CreateArgs(s.bundle, VolumeName(s.spec.Place), os.Getuid(), os.Getgid())
	if _, err := s.hdiutil(ctx, args, password); err != nil {
		_ = os.RemoveAll(s.bundle)
		return err
	}
	return nil
}

// Open attaches the disk image at the mount point. An already attached image is
// refused: State decides the state, not a repeated attach.
func (s *Sparsebundle) Open(ctx context.Context, password []byte) error {
	if fi, err := os.Lstat(s.bundle); err != nil {
		return err
	} else if !fi.IsDir() {
		return fmt.Errorf("%s: not a disk image directory", s.bundle)
	}
	imgs, err := s.info(ctx)
	if err != nil {
		return err
	}
	if len(imgs) > 0 {
		return fmt.Errorf("disk image already attached (%s)", imgs[0].Disk)
	}
	if err := prepareMount(s.mount); err != nil {
		_ = restoreMount(s.mount)
		return err
	}
	if _, err := s.hdiutil(ctx, AttachArgs(s.bundle, s.mount), password); err != nil {
		s.cleanup()
		return err
	}
	if err := checkMounted(s.mount); err != nil {
		s.cleanup()
		return err
	}
	// hdiutil attaches an unencrypted image even with -stdinpass: the image
	// at the mount point must be this encrypted bundle before anything is
	// written to it.
	if st, err := s.State(ctx); st != StateOpen {
		s.cleanup()
		if err == nil {
			err = fmt.Errorf("state %v", st)
		}
		return fmt.Errorf("after attach: %w", err)
	}
	if err := markNeverIndex(s.mount); err != nil {
		s.cleanup()
		return fmt.Errorf("marker %s: %w", NeverIndex, err)
	}
	return nil
}

// cleanup runs after a failed open: forced detach and mount point mode
// 0500. Separate timeout: the open ctx may have expired.
func (s *Sparsebundle) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	_ = s.Close(ctx, true)
}

func markNeverIndex(mount string) error {
	p := filepath.Join(mount, NeverIndex)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		fi, lerr := os.Lstat(p)
		if lerr != nil {
			return lerr
		}
		if !fi.Mode().IsRegular() {
			return errors.New("not a regular file")
		}
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

// CheckClosedPoint checks mode 0500 on an unused mount point.
func (s *Sparsebundle) CheckClosedPoint() error {
	mi, err := Statfs(s.mount)
	if err != nil || mi.Mounted {
		return err
	}
	fi, err := os.Lstat(s.mount)
	if err != nil {
		return err
	}
	if fi.Mode().Perm() != closedMode {
		return fmt.Errorf("%w: %s %#o", ErrPointMode, s.mount, fi.Mode().Perm())
	}
	return nil
}

// Close detaches the whole disk image (device /dev/diskN), wherever it is
// mounted; force means hdiutil detach -force. If no image is found but the mount
// point is mounted, the mount point is detached. After detach the mount point gets 0500.
func (s *Sparsebundle) Close(ctx context.Context, force bool) error {
	imgs, err := s.info(ctx)
	if err != nil {
		return err
	}
	var errs []error
	if len(imgs) == 0 {
		mi, err := Statfs(s.mount)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if mi.Mounted {
			if _, err := s.hdiutil(ctx, DetachArgs(s.mount, force), nil); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for _, img := range imgs {
		if _, err := s.hdiutil(ctx, DetachArgs(img.Disk, force), nil); err != nil {
			errs = append(errs, err)
		}
	}
	if err := restoreMount(s.mount); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
