package fido

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/secret"
)

// CLI is the libfido2 tools backend for Linux and macOS. Input goes to the
// tool's stdin, output is read from stdout; no secrets in arguments,
// environment or files. With PIN=true the tool asks for the PIN in the terminal.
type CLI struct {
	AssertPath string // absolute path of fido2-assert
	CredPath   string // absolute path of fido2-cred
	TokenPath  string // absolute path of fido2-token
	// IDs is the device list (USB vendor and product IDs); empty means any
	// FIDO2 device that fido2-token -L reports.
	IDs []config.USBID
	// Env is the child tool environment. nil means LC_ALL=C only.
	Env []string
}

// NewCLI checks that the paths are absolute: tools are not looked up in PATH.
func NewCLI(assert, cred, token string, ids ...config.USBID) (*CLI, error) {
	for _, p := range []string{assert, cred, token} {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("libfido2 tool path is not absolute: %q", p)
		}
	}
	return &CLI{AssertPath: assert, CredPath: cred, TokenPath: token, IDs: ids}, nil
}

// Name returns the backend name.
func (c *CLI) Name() string { return "libfido2-cli" }

// maxCredID is the credential ID limit: the fido2-assert input fits into the
// locked 4 KiB buffer without growing.
const maxCredID = 1024

// maxOutput is the tool output limit; more is a parse error.
const maxOutput = 64 << 10

// fixedBuffer collects output in a locked buffer of fixed capacity, so that
// buffer growth leaves no copies of the secret in memory.
type fixedBuffer struct {
	sb       *secret.Buffer
	b        []byte
	overflow bool
}

func newFixedBuffer() (*fixedBuffer, error) {
	sb, err := secret.NewLocked(maxOutput)
	if err != nil {
		return nil, err
	}
	return &fixedBuffer{sb: sb, b: sb.Bytes()[:0]}, nil
}

// readFrom reads r until EOF directly into the buffer. Data beyond capacity is
// read into a small wiped slice and flagged as overflow.
func (f *fixedBuffer) readFrom(r io.Reader) error {
	var spill [512]byte
	defer secret.Wipe(spill[:])
	for {
		var n int
		var err error
		if len(f.b) < cap(f.b) {
			n, err = r.Read(f.b[len(f.b):cap(f.b)])
			f.b = f.b[:len(f.b)+n]
		} else {
			n, err = r.Read(spill[:])
			if n > 0 {
				f.overflow = true
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (f *fixedBuffer) wipe() {
	f.b = nil
	f.sb.Destroy()
}

func (c *CLI) env() []string {
	if c.Env != nil {
		return c.Env
	}
	return []string{"LC_ALL=C"}
}

// run starts a tool; stdin is wiped by the caller, stdout is wiped here
// after parse. The tool stdout is a dedicated os.Pipe: an os/exec writer
// that is not an *os.File would pass the hmac-secret output through an
// unwiped io.Copy buffer. stdin via bytes.Reader makes no such copy:
// io.Copy uses WriteTo.
func (c *CLI) run(ctx context.Context, path string, args []string, stdin []byte, parse func(out [][]byte) error) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("tool path is not absolute: %q", path)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = c.env()
	cmd.Stdin = bytes.NewReader(stdin)
	// A child of the tool may hold stderr: after cancel, Wait waits no longer than this.
	cmd.WaitDelay = 2 * time.Second
	out, err := newFixedBuffer()
	if err != nil {
		return err
	}
	defer out.wipe()
	errb := &bytes.Buffer{}
	cmd.Stderr = &limitWriter{w: errb, n: 4096}
	pr, pw, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("output pipe: %w", err)
	}
	cmd.Stdout = pw
	if err := cmd.Start(); err != nil {
		pr.Close()
		pw.Close()
		return fmt.Errorf("start %s: %w", filepath.Base(path), err)
	}
	pw.Close()
	// Canceling ctx unblocks the read even if a child of the tool holds the pipe.
	stop := context.AfterFunc(ctx, func() { _ = pr.SetReadDeadline(time.Unix(1, 0)) })
	rerr := out.readFrom(pr)
	stop()
	pr.Close()
	err = cmd.Wait()
	if ctx.Err() != nil {
		return fmt.Errorf("%w: %v", ErrTimeout, ctx.Err())
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ParseError(errb.Bytes())
		}
		return fmt.Errorf("start %s: %w", filepath.Base(path), err)
	}
	if rerr != nil {
		return fmt.Errorf("%w: read output: %v", ErrProtocol, rerr)
	}
	if out.overflow {
		return fmt.Errorf("%w: output exceeds %d bytes", ErrProtocol, maxOutput)
	}
	return parse(bytes.Split(bytes.TrimRight(out.b, "\n"), []byte("\n")))
}

type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	n := len(p)
	if l.n <= 0 {
		return n, nil
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	l.n -= len(p)
	_, err := l.w.Write(p)
	return n, err
}

var tokenLine = regexp.MustCompile(`^(.+?): vendor=0x([0-9a-fA-F]{4}), product=0x([0-9a-fA-F]{4}) \((.*)\)$`)

// ParseTokenList parses fido2-token -L output.
func ParseTokenList(out []byte) ([]Device, error) {
	var devs []Device
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := tokenLine.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("%w: fido2-token -L line", ErrProtocol)
		}
		v, _ := strconv.ParseUint(m[2], 16, 16)
		p, _ := strconv.ParseUint(m[3], 16, 16)
		devs = append(devs, Device{Path: m[1], VID: uint16(v), PID: uint16(p), Product: m[4]})
	}
	return devs, nil
}

// Devices runs fido2-token -L and filters by IDs.
func (c *CLI) Devices(ctx context.Context) ([]Device, error) {
	var all []Device
	err := c.run(ctx, c.TokenPath, []string{"-L"}, nil, func(lines [][]byte) error {
		var err error
		all, err = ParseTokenList(bytes.Join(lines, []byte("\n")))
		return err
	})
	if err != nil {
		return nil, err
	}
	var out []Device
	for _, d := range all {
		if listed(c.IDs, d.VID, d.PID) {
			out = append(out, d)
		}
	}
	return out, nil
}

func validRPID(s string) error {
	if s == "" || strings.ContainsAny(s, "\n\x00") {
		return errors.New("invalid rp_id")
	}
	return nil
}

// AssertArgs returns the fido2-assert arguments. They hold no secrets: only
// flags and the device path.
func AssertArgs(dev string, pin bool) []string {
	args := []string{"-G", "-h", "-t", "up=true"}
	if pin {
		args = append(args, "-v")
	} else {
		args = append(args, "-t", "uv=true")
	}
	return append(args, dev)
}

// HMACSecret asks every inserted key at once (fanOut): the key that is
// touched answers, a key without the credential is skipped. With PIN the
// keys are asked in turn: the tool reads the PIN from the terminal, and two
// tools at once would share it.
func (c *CLI) HMACSecret(ctx context.Context, req AssertRequest) (*secret.Buffer, error) {
	if err := validRPID(req.RPID); err != nil {
		return nil, err
	}
	if len(req.CredID) == 0 || len(req.CredID) > maxCredID {
		return nil, errors.New("credential ID is empty or longer than 1024 bytes")
	}
	devs, err := c.Devices(ctx)
	if err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, ErrNoDevice
	}
	one := func(ctx context.Context, d Device) (*secret.Buffer, error) { return c.assertOne(ctx, d.Path, req) }
	if !req.PIN {
		return fanOut(ctx, devs, one, func(*secret.Buffer) error { return nil }, (*secret.Buffer).Destroy)
	}
	last := error(ErrNoDevice)
	for _, d := range devs {
		out, err := one(ctx, d)
		if err == nil {
			return out, nil
		}
		last = err
		if !Fallback(err) {
			return nil, err
		}
	}
	return nil, last
}

func (c *CLI) assertOne(ctx context.Context, dev string, req AssertRequest) (*secret.Buffer, error) {
	var cdh [32]byte
	if _, err := io.ReadFull(rand.Reader, cdh[:]); err != nil {
		return nil, err
	}
	if len(req.RPID) > 256 {
		return nil, errors.New("rp_id longer than 256 bytes")
	}
	in, err := secret.NewLocked(4096)
	if err != nil {
		return nil, err
	}
	defer in.Destroy()
	w := in.Bytes()[:0]
	w = appendB64(w, cdh[:])
	w = append(w, req.RPID...)
	w = append(w, '\n')
	w = appendB64(w, req.CredID)
	w = appendB64(w, req.Salt[:])

	var res *secret.Buffer
	err = c.run(ctx, c.AssertPath, AssertArgs(dev, req.PIN), w, func(lines [][]byte) error {
		// cdh, rp_id, authdata, signature, hmac-secret (non-resident credential).
		if len(lines) != 5 {
			return fmt.Errorf("%w: %d lines, expected 5", ErrProtocol, len(lines))
		}
		if string(lines[1]) != req.RPID {
			return fmt.Errorf("%w: rp_id in response differs", ErrProtocol)
		}
		buf := secret.New(base64.StdEncoding.DecodedLen(len(lines[4])))
		n, err := base64.StdEncoding.Decode(buf.Bytes(), lines[4])
		if err != nil || n != 32 {
			buf.Destroy()
			return fmt.Errorf("%w: hmac-secret is not 32 bytes", ErrProtocol)
		}
		res = secret.New(32)
		copy(res.Bytes(), buf.Bytes()[:32])
		buf.Destroy()
		return nil
	})
	secret.Wipe(w)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// DiscoverArgs returns the fido2-assert arguments for a resident credential:
// AssertArgs with -r, so the tool expects no credential ID and prints the
// user ID of each assertion.
func DiscoverArgs(dev string, pin bool) []string {
	args := AssertArgs(dev, pin)
	return append([]string{args[0], "-r"}, args[1:]...)
}

// discoverLines is the fido2-assert -r -h output of one assertion: cdh,
// rp_id, authdata, signature, user ID, hmac-secret.
const discoverLines = 6

// Discover asks every inserted key at once (fanOut), as HMACSecret does: a
// key without the resident credential, or one that Accept rejects, is
// skipped while the others are still waited for. With PIN the keys are
// asked in turn.
func (c *CLI) Discover(ctx context.Context, req DiscoverRequest) (Discovered, error) {
	if err := validRPID(req.RPID); err != nil {
		return Discovered{}, err
	}
	devs, err := c.Devices(ctx)
	if err != nil {
		return Discovered{}, err
	}
	if len(devs) == 0 {
		return Discovered{}, ErrNoDevice
	}
	one := func(ctx context.Context, d Device) (Discovered, error) { return c.discoverOne(ctx, d, req) }
	accept := func(d Discovered) error {
		if req.Accept != nil && !req.Accept(d.UserID) {
			return ErrNotAccepted
		}
		return nil
	}
	if !req.PIN {
		return fanOut(ctx, devs, one, accept, Discovered.Destroy)
	}
	last := error(ErrNoDevice)
	for _, d := range devs {
		out, err := one(ctx, d)
		if err == nil {
			if err = accept(out); err != nil {
				out.Destroy()
			}
		}
		if err == nil {
			return out, nil
		}
		last = err
		if !Fallback(err) {
			return Discovered{}, err
		}
	}
	return Discovered{}, last
}

func (c *CLI) discoverOne(ctx context.Context, d Device, req DiscoverRequest) (Discovered, error) {
	var cdh [32]byte
	if _, err := io.ReadFull(rand.Reader, cdh[:]); err != nil {
		return Discovered{}, err
	}
	if len(req.RPID) > 256 {
		return Discovered{}, errors.New("rp_id longer than 256 bytes")
	}
	in, err := secret.NewLocked(4096)
	if err != nil {
		return Discovered{}, err
	}
	defer in.Destroy()
	w := in.Bytes()[:0]
	w = appendB64(w, cdh[:])
	w = append(w, req.RPID...)
	w = append(w, '\n')
	// Two salts go as one 64-byte blob: libfido2 takes a salt of 32 or 64
	// bytes and returns an output of the same length.
	var salts [64]byte
	defer secret.Wipe(salts[:])
	n := copy(salts[:], req.Salt[:])
	if req.Salt2 != nil {
		n += copy(salts[32:], req.Salt2[:])
	}
	w = appendB64(w, salts[:n])

	var res Discovered
	err = c.run(ctx, c.AssertPath, DiscoverArgs(d.Path, req.PIN), w, func(lines [][]byte) error {
		var perr error
		res, perr = parseDiscover(lines, req.RPID, req.Salt2 != nil)
		return perr
	})
	secret.Wipe(w)
	if err != nil {
		return Discovered{}, err
	}
	res.Device = d
	return res, nil
}

// parseDiscover parses fido2-assert -r -h output. More than one assertion
// is refused, not resolved: which credential answers would depend on the
// order the key keeps them in. two expects the 64-byte output of two salts.
func parseDiscover(lines [][]byte, rpid string, two bool) (Discovered, error) {
	if len(lines) == 0 || len(lines)%discoverLines != 0 {
		return Discovered{}, fmt.Errorf("%w: %d lines, expected %d per assertion", ErrProtocol, len(lines), discoverLines)
	}
	if len(lines) > discoverLines {
		return Discovered{}, ErrManyCredentials
	}
	if string(lines[1]) != rpid {
		return Discovered{}, fmt.Errorf("%w: rp_id in response differs", ErrProtocol)
	}
	uid, err := base64.StdEncoding.DecodeString(string(lines[4]))
	if err != nil || len(uid) == 0 || len(uid) > MaxUserID {
		return Discovered{}, fmt.Errorf("%w: user ID is empty or longer than %d bytes", ErrProtocol, MaxUserID)
	}
	want := 32
	if two {
		want = 64
	}
	buf := secret.New(base64.StdEncoding.DecodedLen(len(lines[5])))
	n, err := base64.StdEncoding.Decode(buf.Bytes(), lines[5])
	if err != nil || n != want {
		buf.Destroy()
		return Discovered{}, fmt.Errorf("%w: hmac-secret is not %d bytes", ErrProtocol, want)
	}
	out := Discovered{UserID: uid, HMAC: secret.New(32)}
	copy(out.HMAC.Bytes(), buf.Bytes()[:32])
	if two {
		out.HMAC2 = secret.New(32)
		copy(out.HMAC2.Bytes(), buf.Bytes()[32:64])
	}
	buf.Destroy()
	return out, nil
}

func appendB64(dst, src []byte) []byte {
	n := base64.StdEncoding.EncodedLen(len(src))
	start := len(dst)
	if start+n+1 > cap(dst) {
		grown := make([]byte, start, start+n+1+256)
		copy(grown, dst)
		dst = grown
	}
	dst = dst[:start+n+1]
	base64.StdEncoding.Encode(dst[start:start+n], src)
	dst[start+n] = '\n'
	return dst
}

// CredArgs returns the fido2-cred arguments: hmac-secret, credProtect=uv-required (3),
// user verification; -r for a resident credential.
func CredArgs(dev string, resident bool) []string {
	args := []string{"-M", "-h"}
	if resident {
		args = append(args, "-r")
	}
	return append(args, "-v", "-c", "3", dev, "es256")
}

// MakeCredential creates a credential on the only inserted key.
func (c *CLI) MakeCredential(ctx context.Context, req CredentialRequest) (Credential, error) {
	if err := validRPID(req.RPID); err != nil {
		return Credential{}, err
	}
	if req.UserName == "" || strings.ContainsAny(req.UserName, "\n\x00") || len(req.UserID) == 0 || len(req.UserID) > MaxUserID {
		return Credential{}, errors.New("invalid user name or user ID")
	}
	devs, err := c.Devices(ctx)
	if err != nil {
		return Credential{}, err
	}
	switch len(devs) {
	case 0:
		return Credential{}, ErrNoDevice
	case 1:
	default:
		return Credential{}, errors.New("more than one key inserted: leave one")
	}
	var cdh [32]byte
	if _, err := io.ReadFull(rand.Reader, cdh[:]); err != nil {
		return Credential{}, err
	}
	var in []byte
	in = appendB64(in, cdh[:])
	in = append(in, req.RPID+"\n"+req.UserName+"\n"...)
	in = appendB64(in, req.UserID)
	var cred Credential
	err = c.run(ctx, c.CredPath, CredArgs(devs[0].Path, req.Resident), in, func(lines [][]byte) error {
		if len(lines) < 6 {
			return fmt.Errorf("%w: %d lines, expected at least 6", ErrProtocol, len(lines))
		}
		id, err := base64.StdEncoding.DecodeString(string(lines[4]))
		if err != nil || len(id) == 0 {
			return fmt.Errorf("%w: credential ID", ErrProtocol)
		}
		cred = Credential{ID: id, Device: devs[0]}
		return nil
	})
	return cred, err
}

// Counters are the fingerprint counters of a key, read with fido2-token -I
// without a touch.
type Counters struct {
	Device Device
	// UVRetries is the fingerprint attempts left: a miss lowers it, a
	// success restores the key maximum. -1 when the key does not report it.
	UVRetries int
}

// ParseCounters reads the counters from fido2-token -I output.
func ParseCounters(lines [][]byte) Counters {
	c := Counters{UVRetries: -1}
	for _, l := range lines {
		k, v, ok := strings.Cut(string(l), ":")
		if !ok || strings.TrimSpace(k) != "uv retries" {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			c.UVRetries = n
		}
	}
	return c
}

// Counters reads the counters of every listed key.
func (c *CLI) Counters(ctx context.Context) ([]Counters, error) {
	devs, err := c.Devices(ctx)
	if err != nil {
		return nil, err
	}
	var out []Counters
	for _, d := range devs {
		var k Counters
		err := c.run(ctx, c.TokenPath, []string{"-I", d.Path}, nil, func(lines [][]byte) error {
			k = ParseCounters(lines)
			return nil
		})
		if err != nil {
			return nil, err
		}
		k.Device = d
		out = append(out, k)
	}
	return out, nil
}

// CounterReader is a backend that reads the counters (the libfido2 tools).
type CounterReader interface {
	Counters(ctx context.Context) ([]Counters, error)
}
