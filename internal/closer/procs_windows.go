package closer

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WindowsProcs — processes of the current user: Toolhelp32 snapshot, program
// path from QueryFullProcessImageName, user from the process token.
// Processes that cannot be opened with PROCESS_QUERY_LIMITED_INFORMATION
// (foreign protected, system) are neither returned nor touched.
type WindowsProcs struct {
	user *windows.SID
	self uint32
	// MaxHolderFiles — limit of files passed to Restart Manager
	// when looking for holders (default 8192).
	MaxHolderFiles int
}

// NewWindowsProcs — processes of the user of the current process.
func NewWindowsProcs() (*WindowsProcs, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("process user: %w", err)
	}
	sid, err := tu.User.Sid.Copy()
	if err != nil {
		return nil, err
	}
	return &WindowsProcs{user: sid, self: windows.GetCurrentProcessId(), MaxHolderFiles: 8192}, nil
}

// inspect opens a process with access (plus query) and returns the handle
// if it runs as the current user. The program path is exe.
func (w *WindowsProcs) inspect(pid uint32, access uint32) (windows.Handle, string, error) {
	h, err := windows.OpenProcess(access|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, "", err
	}
	ok, err := w.ownedBy(h)
	if err != nil || !ok {
		windows.CloseHandle(h)
		if err == nil {
			err = errors.New("process of another user")
		}
		return 0, "", err
	}
	exe, err := imagePath(h)
	if err != nil {
		windows.CloseHandle(h)
		return 0, "", err
	}
	return h, exe, nil
}

func (w *WindowsProcs) ownedBy(h windows.Handle) (bool, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return false, err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return false, err
	}
	return tu.User.Sid.Equals(w.user), nil
}

func imagePath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// each walks the process snapshot, except this process.
func (w *WindowsProcs) each(ctx context.Context, fn func(pid uint32) error) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return fmt.Errorf("process snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	err = windows.Process32First(snap, &e)
	for err == nil {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if e.ProcessID != 0 && e.ProcessID != w.self {
			if ferr := fn(e.ProcessID); ferr != nil {
				return ferr
			}
		}
		err = windows.Process32Next(snap, &e)
	}
	if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil
	}
	return fmt.Errorf("process snapshot: %w", err)
}

// Find — processes of the current user whose program matches a listed path,
// case-insensitive.
func (w *WindowsProcs) Find(ctx context.Context, exes []string) ([]Proc, error) {
	if len(exes) == 0 {
		return nil, nil
	}
	var out []Proc
	err := w.each(ctx, func(pid uint32) error {
		h, exe, err := w.inspect(pid, 0)
		if err != nil {
			return nil
		}
		windows.CloseHandle(h)
		if MatchExe(exe, exes) {
			out = append(out, Proc{PID: int(pid), Exe: exe})
		}
		return nil
	})
	return out, err
}

// Holders — processes of the current user whose program is inside dir,
// and processes Restart Manager reports as holders of files in dir.
// Restart Manager does not see a process working directory; such a holder
// is handled by the forced unmount.
func (w *WindowsProcs) Holders(ctx context.Context, dir string) ([]Proc, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("directory is not absolute: %q", dir)
	}
	seen := map[uint32]bool{}
	var out []Proc
	err := w.each(ctx, func(pid uint32) error {
		h, exe, err := w.inspect(pid, 0)
		if err != nil {
			return nil
		}
		windows.CloseHandle(h)
		if InsideDir(exe, dir) {
			seen[pid] = true
			out = append(out, Proc{PID: int(pid), Exe: exe})
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	max := w.MaxHolderFiles
	if max <= 0 {
		max = 8192
	}
	pids, rerr := rmHolders(ctx, dir, max)
	for _, pid := range pids {
		if seen[pid] || pid == w.self {
			continue
		}
		h, exe, err := w.inspect(pid, 0)
		if err != nil {
			continue
		}
		windows.CloseHandle(h)
		seen[pid] = true
		out = append(out, Proc{PID: int(pid), Exe: exe})
	}
	return out, rerr
}

// Process windows for WM_CLOSE. The EnumWindows callback is created once;
// the callback parameter is a target index, not a Go pointer.
var (
	modUser32           = windows.NewLazySystemDLL("user32.dll")
	procEnumWindows     = modUser32.NewProc("EnumWindows")
	procPostMessageW    = modUser32.NewProc("PostMessageW")
	procLockWorkStation = modUser32.NewProc("LockWorkStation")
	enumOnce            sync.Once
	enumCB              uintptr
	enumMu              sync.Mutex
	enumTargets         = map[uintptr]*enumTarget{}
	enumSeq             uintptr
)

const wmClose = 0x0010

type enumTarget struct {
	pid   uint32
	hwnds []windows.HWND
}

func enumWindowsProc(hwnd windows.HWND, key uintptr) uintptr {
	enumMu.Lock()
	t := enumTargets[key]
	enumMu.Unlock()
	if t == nil {
		return 0
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err == nil && pid == t.pid {
		t.hwnds = append(t.hwnds, hwnd)
	}
	return 1
}

func topWindows(pid uint32) ([]windows.HWND, error) {
	if err := procEnumWindows.Find(); err != nil {
		return nil, err
	}
	enumOnce.Do(func() { enumCB = windows.NewCallback(enumWindowsProc) })
	t := &enumTarget{pid: pid}
	enumMu.Lock()
	enumSeq++
	key := enumSeq
	enumTargets[key] = t
	enumMu.Unlock()
	defer func() {
		enumMu.Lock()
		delete(enumTargets, key)
		enumMu.Unlock()
	}()
	if r, _, e := procEnumWindows.Call(enumCB, key); r == 0 {
		return nil, fmt.Errorf("EnumWindows: %w", e)
	}
	return t.hwnds, nil
}

// Terminate — WM_CLOSE to each top-level window of the process. If the process
// is gone or runs another program, nothing is done. A process without windows
// has no graceful termination: Closer calls Kill after the pause.
func (w *WindowsProcs) Terminate(p Proc) error {
	h, exe, err := w.inspect(uint32(p.PID), 0)
	if err != nil {
		return nil
	}
	windows.CloseHandle(h)
	if p.Exe != "" && !SamePath(exe, p.Exe) {
		return nil
	}
	hwnds, err := topWindows(uint32(p.PID))
	if err != nil {
		return err
	}
	if len(hwnds) == 0 {
		return nil
	}
	if err := procPostMessageW.Find(); err != nil {
		return err
	}
	var errs []error
	for _, hw := range hwnds {
		if r, _, e := procPostMessageW.Call(uintptr(hw), wmClose, 0, 0); r == 0 {
			errs = append(errs, e)
		}
	}
	if len(errs) == len(hwnds) {
		return fmt.Errorf("WM_CLOSE: %w", errors.Join(errs...))
	}
	return nil
}

// Kill — TerminateProcess after rechecking the user and
// the program: the pid may have been reused by another process.
func (w *WindowsProcs) Kill(p Proc) error {
	h, exe, err := w.inspect(uint32(p.PID), windows.PROCESS_TERMINATE)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	if p.Exe != "" && !SamePath(exe, p.Exe) {
		return nil
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("TerminateProcess: %w", err)
	}
	return nil
}

// Alive — the process has not exited, runs as the current user and runs the same
// program.
func (w *WindowsProcs) Alive(p Proc) bool {
	h, exe, err := w.inspect(uint32(p.PID), windows.SYNCHRONIZE)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, err := windows.WaitForSingleObject(h, 0)
	if err != nil || ev != uint32(windows.WAIT_TIMEOUT) {
		return false
	}
	return p.Exe == "" || SamePath(exe, p.Exe)
}

// HiddenRunner runs a program without a console window (CREATE_NO_WINDOW):
// the watcher runs without a console, and each run of ssh-add or
// cppcryptfsctl would otherwise open a window.
type HiddenRunner struct{}

// Run — runs argv[0] by absolute path, without a shell.
func (HiddenRunner) Run(ctx context.Context, argv []string) error {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return errors.New("command is empty or path is not absolute")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	var stderr limitedBuf
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(string(stderr.b)); msg != "" {
			return fmt.Errorf("%s: %w: %s", filepath.Base(argv[0]), err, msg)
		}
		return fmt.Errorf("%s: %w", filepath.Base(argv[0]), err)
	}
	return nil
}
