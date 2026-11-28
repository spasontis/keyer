package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// cppcryptfs backend: gocryptfs-format ciphertext in Root\cipher, a Dokany
// volume at Root\mnt. Dokany is installed once with administrator rights,
// mounting needs no rights.
//
// FAILED counts as LOCKED. The watcher (Supervisor) starts cppcryptfs in a
// job object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: if the watcher crashes or
// is stopped, cppcryptfs exits and Dokany removes the volumes. Open works only with
// this instance: the pipe server is verified by pid, user and program
// path.

// ErrNotSupervised means cppcryptfs was not started by the watcher.
var ErrNotSupervised = errors.New("cppcryptfs not started by the watcher: run keyer watch first")

// CppcryptfsTools holds backend program and file paths.
type CppcryptfsTools struct {
	Exe     string // cppcryptfs.exe
	Ctl     string // cppcryptfsctl.exe
	Dokan   string // Dokany driver
	PIDFile string // pid of the cppcryptfs started by the watcher
}

// CppcryptfsDirs returns the cppcryptfs search directories: Program Files and
// LocalAppData\Programs.
func CppcryptfsDirs() []string {
	var out []string
	if pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err == nil {
		out = append(out, filepath.Join(pf, "cppcryptfs"))
	}
	if la, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0); err == nil {
		out = append(out, filepath.Join(la, "Programs", "cppcryptfs"))
	}
	return out
}

// DokanDrivers returns the Dokany 2 and 1 driver files.
func DokanDrivers() []string {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil
	}
	return []string{filepath.Join(sys, "drivers", "dokan2.sys"), filepath.Join(sys, "drivers", "dokan1.sys")}
}

func regular(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// FindCppcryptfs looks for cppcryptfs.exe and cppcryptfsctl.exe in one directory
// and for the Dokany driver. If not found, fields stay empty and an error is returned; the vault
// is still created: State does not depend on the programs, close fails with an error.
func FindCppcryptfs(dirs []string, pidFile string) (CppcryptfsTools, error) {
	t := CppcryptfsTools{PIDFile: pidFile}
	var errs []error
	for _, d := range dirs {
		exe, ctl := filepath.Join(d, "cppcryptfs.exe"), filepath.Join(d, "cppcryptfsctl.exe")
		if regular(exe) && regular(ctl) {
			t.Exe, t.Ctl = exe, ctl
			break
		}
	}
	if t.Exe == "" {
		errs = append(errs, fmt.Errorf("cppcryptfs.exe and cppcryptfsctl.exe not found in %s", strings.Join(dirs, "; ")))
	}
	for _, d := range DokanDrivers() {
		if regular(d) {
			t.Dokan = d
			break
		}
	}
	if t.Dokan == "" {
		errs = append(errs, errors.New("Dokany driver not installed"))
	}
	return t, errors.Join(errs...)
}

// Cppcryptfs is the vault of one place.
type Cppcryptfs struct {
	spec  Spec
	tools CppcryptfsTools
	// Wait is the mount and unmount confirmation timeout (15 s).
	Wait time.Duration
}

// NewCppcryptfs returns the vault of a place. Backend gocryptfs is accepted too: the format
// is the same, a vault from Linux opens here.
func NewCppcryptfs(spec Spec, tools CppcryptfsTools) (*Cppcryptfs, error) {
	switch spec.Backend {
	case "cppcryptfs", "gocryptfs":
	default:
		return nil, fmt.Errorf("backend %q is not supported on Windows", spec.Backend)
	}
	if !filepath.IsAbs(spec.Root) || filepath.Clean(spec.Root) != spec.Root {
		return nil, fmt.Errorf("place root is not absolute: %q", spec.Root)
	}
	return &Cppcryptfs{spec: spec, tools: tools, Wait: 15 * time.Second}, nil
}

func (c *Cppcryptfs) Name() string       { return c.spec.Place }
func (c *Cppcryptfs) MountPoint() string { return c.spec.MountPoint() }
func (c *Cppcryptfs) cipher() string     { return filepath.Join(c.spec.Root, cppCipherDir) }

// State is derived from the mount point (PointState).
func (c *Cppcryptfs) State(ctx context.Context) (State, error) {
	if err := ctx.Err(); err != nil {
		return StateFail, err
	}
	return PointState(c.MountPoint())
}

// Probe checks the programs, the driver and the supervised cppcryptfs instance.
func (c *Cppcryptfs) Probe(ctx context.Context) error {
	if c.tools.Exe == "" || c.tools.Ctl == "" {
		return errors.New("cppcryptfs not found")
	}
	if c.tools.Dokan == "" {
		return errors.New("Dokany driver not installed")
	}
	h, err := c.connect(ctx)
	if err != nil {
		return err
	}
	windows.CloseHandle(h)
	return nil
}

// Create creates the ciphertext with cppcryptfsctl --init; the password is sent
// twice to stdin. The mount point is created empty.
func (c *Cppcryptfs) Create(ctx context.Context, password []byte) error {
	if c.tools.Ctl == "" {
		return errors.New("cppcryptfsctl.exe not found")
	}
	in, err := PasswordInput(password, 2)
	if err != nil {
		return err
	}
	defer wipeBytes(in)
	if regular(filepath.Join(c.cipher(), cppConfFile)) {
		return fmt.Errorf("vault already created: %s", c.cipher())
	}
	if err := os.MkdirAll(c.cipher(), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(c.MountPoint(), 0o700); err != nil {
		return err
	}
	if err := runCtl(ctx, c.tools.Ctl, InitArgs(c.cipher()), in); err != nil {
		return fmt.Errorf("cppcryptfsctl --init: %w", err)
	}
	if !regular(filepath.Join(c.cipher(), cppConfFile)) {
		return fmt.Errorf("cppcryptfsctl --init: %s did not appear", cppConfFile)
	}
	return nil
}

// Open mounts through the cppcryptfs control pipe; if the pipe fails,
// through cppcryptfsctl with the password on stdin. Both paths talk only to
// the watcher instance. The result is confirmed by PointState.
func (c *Cppcryptfs) Open(ctx context.Context, password []byte) error {
	if err := checkVaultPassword(password); err != nil {
		return err
	}
	if c.tools.Exe == "" || c.tools.Ctl == "" {
		return errors.New("cppcryptfs not found")
	}
	if !regular(filepath.Join(c.cipher(), cppConfFile)) {
		return fmt.Errorf("%s has no %s", c.cipher(), cppConfFile)
	}
	st, err := c.State(ctx)
	if err != nil {
		return err
	}
	if st != StateClosed {
		return fmt.Errorf("mount point %s: %v", c.MountPoint(), st)
	}
	if err := emptyPlainDir(c.MountPoint()); err != nil {
		return err
	}

	// The pipe server is verified before either path: only the watcher instance
	// receives the password.
	h, err := c.connect(ctx)
	if err != nil {
		return err
	}
	windows.CloseHandle(h)
	perr := c.mountPipe(ctx, password)
	if perr == nil {
		return c.waitState(ctx, StateOpen)
	}
	if errors.Is(perr, ErrNotSupervised) {
		return perr
	}
	in, err := PasswordInput(password, 1)
	if err != nil {
		return err
	}
	cerr := runCtl(ctx, c.tools.Ctl, MountArgs(c.cipher(), c.MountPoint()), in)
	wipeBytes(in)
	if cerr != nil {
		return errors.Join(fmt.Errorf("control pipe: %w", perr), fmt.Errorf("cppcryptfsctl: %w", cerr))
	}
	return c.waitState(ctx, StateOpen)
}

func (c *Cppcryptfs) waitState(ctx context.Context, want State) error {
	wait := c.Wait
	if wait <= 0 {
		wait = 15 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		st, err := c.State(ctx)
		if err == nil && st == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("mount point %s did not reach %v (now %v, %v)", c.MountPoint(), want, st, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Close runs cppcryptfsctl --unmount, with --force when force is set. A forced
// close after which the mount point is still open terminates the watcher
// instance: Dokany removes all volumes, the watcher starts cppcryptfs
// again.
func (c *Cppcryptfs) Close(ctx context.Context, force bool) error {
	if st, serr := c.State(ctx); serr == nil && st == StateClosed {
		return nil
	}
	if c.tools.Ctl == "" {
		return errors.New("cppcryptfsctl.exe not found")
	}
	err := runCtl(ctx, c.tools.Ctl, UnmountArgs(c.MountPoint(), force), nil)
	if err == nil {
		err = c.waitState(ctx, StateClosed)
		if err == nil {
			return nil
		}
	}
	if !force {
		return err
	}
	if st, serr := c.State(ctx); serr == nil && st == StateClosed {
		return nil
	}
	if kerr := c.killSupervised(); kerr != nil {
		return errors.Join(err, kerr)
	}
	if werr := c.waitState(ctx, StateClosed); werr != nil {
		return errors.Join(err, werr)
	}
	return nil
}

// supervisedPID reads the pid from the watcher file.
func supervisedPID(path string) (uint32, error) {
	if path == "" {
		return 0, ErrNotSupervised
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, ErrNotSupervised
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	if err != nil || v == 0 {
		return 0, fmt.Errorf("%w: pid file not parsed", ErrNotSupervised)
	}
	return uint32(v), nil
}

// verifyProcess checks that process pid runs as the current user and its
// program is exe. Returns an open handle with access.
func verifyProcess(pid uint32, exe string, access uint32) (windows.Handle, error) {
	h, err := windows.OpenProcess(access|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	fail := func(e error) (windows.Handle, error) { windows.CloseHandle(h); return 0, e }
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return fail(err)
	}
	tu, err := tok.GetTokenUser()
	tok.Close()
	if err != nil {
		return fail(err)
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fail(err)
	}
	if !tu.User.Sid.Equals(me.User.Sid) {
		return fail(fmt.Errorf("process %d belongs to another user", pid))
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return fail(err)
	}
	if got := windows.UTF16ToString(buf[:n]); !sameWinPath(got, exe) {
		return fail(fmt.Errorf("process %d is %s, expected %s", pid, got, exe))
	}
	return h, nil
}

func (c *Cppcryptfs) killSupervised() error {
	pid, err := supervisedPID(c.tools.PIDFile)
	if err != nil {
		return err
	}
	h, err := verifyProcess(pid, c.tools.Exe, windows.PROCESS_TERMINATE)
	if err != nil {
		return fmt.Errorf("cppcryptfs %d: %w", pid, err)
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 1)
}

// connect opens the control pipe and verifies the server against the watcher
// instance. SECURITY_IDENTIFICATION prevents the server from acting on behalf
// of Keyer.
func (c *Cppcryptfs) connect(ctx context.Context) (windows.Handle, error) {
	want, err := supervisedPID(c.tools.PIDFile)
	if err != nil {
		return 0, err
	}
	name, _ := windows.UTF16PtrFromString(CppPipeName)
	var h windows.Handle
	for {
		h, err = windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			break
		}
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return 0, fmt.Errorf("%w: no pipe", ErrNotSupervised)
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return 0, fmt.Errorf("cppcryptfs pipe: %w", err)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	if pid != want {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%w: pipe held by process %d, the watcher started %d", ErrNotSupervised, pid, want)
	}
	ph, err := verifyProcess(pid, c.tools.Exe, 0)
	if err != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("pipe server: %w", err)
	}
	windows.CloseHandle(ph)
	return h, nil
}

// mountPipe sends the mount message to the control pipe and parses the response.
func (c *Cppcryptfs) mountPipe(ctx context.Context, password []byte) error {
	h, err := c.connect(ctx)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	if err := windows.SetNamedPipeHandleState(h, &mode, nil, nil); err != nil {
		return fmt.Errorf("pipe mode: %w", err)
	}
	msg, err := MountMessage(c.tools.Exe, c.cipher(), c.MountPoint(), password)
	if err != nil {
		return err
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&msg[0])), len(msg)*2)
	defer wipe16(msg)

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			windows.CancelIoEx(h, nil)
		case <-done:
		}
	}()
	var n uint32
	if err := windows.WriteFile(h, raw, &n, nil); err != nil {
		return fmt.Errorf("pipe write: %w", err)
	}
	if int(n) != len(raw) {
		return errors.New("pipe write: message not sent in full")
	}
	resp := make([]uint16, cppMaxMessage/2)
	rb := unsafe.Slice((*byte)(unsafe.Pointer(&resp[0])), len(resp)*2)
	if err := windows.ReadFile(h, rb, &n, nil); err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return fmt.Errorf("pipe response: %w", err)
	}
	return ParseCtlResponse(windows.UTF16ToString(resp[:n/2]))
}

// runCtl starts cppcryptfsctl without a window; stdin holds password prompt answers
// or is empty. Output in the error is cut to the first line.
func runCtl(ctx context.Context, ctl string, args []string, stdin []byte) error {
	if !filepath.IsAbs(ctl) {
		return errors.New("cppcryptfsctl path is not absolute")
	}
	cmd := exec.CommandContext(ctx, ctl, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out limitedWriter
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		if msg := clip(string(out.b)); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

type limitedWriter struct{ b []byte }

func (l *limitedWriter) Write(p []byte) (int, error) {
	if room := 1024 - len(l.b); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		l.b = append(l.b, p[:room]...)
	}
	return len(p), nil
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Supervisor keeps cppcryptfs in the watcher job object.
type Supervisor struct {
	Tools CppcryptfsTools
	// Restart is the pause before restarting after cppcryptfs exits (2 s).
	Restart time.Duration

	once sync.Once
	err  error
	job  windows.Handle
}

var (
	modKernel32       = windows.NewLazySystemDLL("kernel32.dll")
	procWaitNamedPipe = modKernel32.NewProc("WaitNamedPipeW")
)

// pipeExists reports whether a pipe with this name exists (WaitNamedPipe without connecting).
func pipeExists(timeout time.Duration) bool {
	if procWaitNamedPipe.Find() != nil {
		return false
	}
	name, _ := windows.UTF16PtrFromString(CppPipeName)
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 1
	}
	r, _, e := procWaitNamedPipe.Call(uintptr(unsafe.Pointer(name)), uintptr(ms))
	return r != 0 || errors.Is(e, windows.ERROR_SEM_TIMEOUT)
}

// Start runs once per process: creates the job object, starts
// cppcryptfs --tray, writes the pid and waits for the pipe. If the pipe exists before start,
// it is refused: a foreign instance does not close with the watcher, and Keyer does
// not use it.
func (s *Supervisor) Start() error {
	s.once.Do(func() { s.err = s.start() })
	return s.err
}

func (s *Supervisor) start() error {
	if s.Tools.Exe == "" || s.Tools.PIDFile == "" {
		return errors.New("cppcryptfs not found")
	}
	if pipeExists(time.Millisecond) {
		return errors.New("cppcryptfs already running outside the watcher: close it, the watcher starts its own")
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("job object: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return fmt.Errorf("job object: %w", err)
	}
	s.job = job
	cmd, err := s.launch()
	if err != nil {
		return err
	}
	go s.keep(cmd)
	return nil
}

// launch starts cppcryptfs, assigns it to the job and waits 10 s for the pipe.
func (s *Supervisor) launch() (*exec.Cmd, error) {
	cmd := exec.Command(s.Tools.Exe, "--tray")
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("cppcryptfs start: %w", err)
	}
	pid := uint32(cmd.Process.Pid)
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err == nil {
		err = windows.AssignProcessToJobObject(s.job, h)
		windows.CloseHandle(h)
	}
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("cppcryptfs to job object: %w", err)
	}
	if err := writePID(s.Tools.PIDFile, pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	deadline := time.Now().Add(10 * time.Second)
	for !pipeExists(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = os.Remove(s.Tools.PIDFile)
			return nil, errors.New("cppcryptfs did not open the control pipe within 10 s")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return cmd, nil
}

// keep restarts cppcryptfs after it exits. The job object closes
// only with the watcher process.
func (s *Supervisor) keep(cmd *exec.Cmd) {
	pause := s.Restart
	if pause <= 0 {
		pause = 2 * time.Second
	}
	for {
		_ = cmd.Wait()
		_ = os.Remove(s.Tools.PIDFile)
		time.Sleep(pause)
		next, err := s.launch()
		if err != nil {
			continue
		}
		cmd = next
	}
}

func writePID(path string, pid uint32) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatUint(uint64(pid), 10)+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
