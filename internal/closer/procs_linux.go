package closer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ProcFS — processes of the current user from /proc. Matching is by the full
// program path (/proc/<pid>/exe), not by name. Processes whose
// real or effective uid differs are neither returned nor touched.
// The Keyer process itself is not included.
type ProcFS struct {
	// Root — proc directory; empty means /proc.
	Root string
	// UID — user; -1 means the process user.
	UID int
	// Self — pid that is never touched; 0 means the pid of this process.
	Self int
}

// NewProcFS — processes of the user of this process.
func NewProcFS() *ProcFS { return &ProcFS{UID: -1} }

func (p *ProcFS) root() string {
	if p.Root == "" {
		return "/proc"
	}
	return p.Root
}

func (p *ProcFS) uid() int {
	if p.UID < 0 {
		return os.Getuid()
	}
	return p.UID
}

func (p *ProcFS) self() int {
	if p.Self == 0 {
		return os.Getpid()
	}
	return p.Self
}

const deletedSuffix = " (deleted)"

// exe — the program path of a process. If the program was replaced after start, the kernel
// appends " (deleted)"; the suffix is stripped, the process stays the same.
func (p *ProcFS) exe(pid int) (string, error) {
	s, err := os.Readlink(filepath.Join(p.root(), strconv.Itoa(pid), "exe"))
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(s, deletedSuffix), nil
}

// owned — real and effective uid of the process match the user.
func (p *ProcFS) owned(pid int) bool {
	f, err := os.Open(filepath.Join(p.root(), strconv.Itoa(pid), "status"))
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		f := strings.Fields(line[len("Uid:"):])
		if len(f) < 2 {
			return false
		}
		want := strconv.Itoa(p.uid())
		return f[0] == want && f[1] == want
	}
	return false
}

// zombie — the process exited but was not reaped by its parent.
func (p *ProcFS) zombie(pid int) bool {
	b, err := os.ReadFile(filepath.Join(p.root(), strconv.Itoa(pid), "stat"))
	if err != nil {
		return true
	}
	// The state field follows the name in parentheses; the name may contain ")".
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return false
	}
	return b[i+2] == 'Z' || b[i+2] == 'X'
}

// pids — numeric /proc directories except its own.
func (p *ProcFS) pids(ctx context.Context) ([]int, error) {
	ents, err := os.ReadDir(p.root())
	if err != nil {
		return nil, err
	}
	self := p.self()
	var out []int
	for _, e := range ents {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == self {
			continue
		}
		out = append(out, pid)
	}
	return out, nil
}

// Find — processes whose program matches one of the paths. A path from
// settings is compared as is and after resolving symlinks:
// /proc/<pid>/exe always points to the real file.
func (p *ProcFS) Find(ctx context.Context, exes []string) ([]Proc, error) {
	want := map[string]bool{}
	for _, e := range exes {
		if !filepath.IsAbs(e) {
			return nil, fmt.Errorf("program path is not absolute: %q", e)
		}
		want[filepath.Clean(e)] = true
		if r, err := filepath.EvalSymlinks(e); err == nil {
			want[r] = true
		}
	}
	if len(want) == 0 {
		return nil, nil
	}
	pids, err := p.pids(ctx)
	if err != nil {
		return nil, err
	}
	var out []Proc
	for _, pid := range pids {
		if !p.owned(pid) {
			continue
		}
		exe, err := p.exe(pid)
		if err != nil || !want[exe] {
			continue
		}
		out = append(out, Proc{PID: pid, Exe: exe})
	}
	return out, nil
}

func inside(path, dir string) bool {
	path = strings.TrimSuffix(path, deletedSuffix)
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// Holders — processes whose working directory, root, program,
// open file or memory-mapped file is inside dir. The links
// /proc/<pid>/fd are read by the kernel from the directory entry, without calling FUSE:
// a hung vault does not stall the poll.
func (p *ProcFS) Holders(ctx context.Context, dir string) ([]Proc, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("directory is not absolute: %q", dir)
	}
	dir = filepath.Clean(dir)
	// The place root is resolved without entering the mount point.
	if r, err := filepath.EvalSymlinks(filepath.Dir(dir)); err == nil {
		dir = filepath.Join(r, filepath.Base(dir))
	}
	pids, err := p.pids(ctx)
	if err != nil {
		return nil, err
	}
	var out []Proc
	for _, pid := range pids {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if !p.owned(pid) {
			continue
		}
		exe, err := p.exe(pid)
		if err != nil {
			continue
		}
		if p.holds(pid, exe, dir) {
			out = append(out, Proc{PID: pid, Exe: exe})
		}
	}
	return out, nil
}

func (p *ProcFS) holds(pid int, exe, dir string) bool {
	base := filepath.Join(p.root(), strconv.Itoa(pid))
	if inside(exe, dir) {
		return true
	}
	for _, n := range []string{"cwd", "root"} {
		if s, err := os.Readlink(filepath.Join(base, n)); err == nil && inside(s, dir) {
			return true
		}
	}
	fds, err := os.ReadDir(filepath.Join(base, "fd"))
	if err == nil {
		for _, fd := range fds {
			if s, err := os.Readlink(filepath.Join(base, "fd", fd.Name())); err == nil && inside(s, dir) {
				return true
			}
		}
	}
	return mapsHold(filepath.Join(base, "maps"), dir)
}

// mapsHold — /proc/<pid>/maps has a file inside dir. The path is the sixth field
// through the end of the line.
func mapsHold(path, dir string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, '/')
		if i < 0 {
			continue
		}
		if inside(line[i:], dir) {
			return true
		}
	}
	return false
}

// Alive — the process is alive, not a zombie, owned by the user and runs the same
// program: a pid reused by a new process does not count as the same.
func (p *ProcFS) Alive(pr Proc) bool {
	if pr.PID <= 0 || pr.PID == p.self() {
		return false
	}
	if !p.owned(pr.PID) || p.zombie(pr.PID) {
		return false
	}
	exe, err := p.exe(pr.PID)
	return err == nil && exe == pr.Exe
}

// Terminate — SIGTERM.
func (p *ProcFS) Terminate(pr Proc) error { return p.signal(pr, unix.SIGTERM) }

// Kill — SIGKILL.
func (p *ProcFS) Kill(pr Proc) error { return p.signal(pr, unix.SIGKILL) }

// ErrNotSame — the pid now belongs to another program or another
// user.
var ErrNotSame = errors.New("process changed: signal not sent")

// signal sends a signal via pidfd: the descriptor is taken before the program
// check, so a pid reused by a new process after the check does not get
// the signal. On kernels without pidfd_open (before 5.3), kill(2) after the check.
func (p *ProcFS) signal(pr Proc, sig unix.Signal) error {
	if pr.PID <= 0 || pr.PID == p.self() {
		return ErrNotSame
	}
	fd, err := unix.PidfdOpen(pr.PID, 0)
	if errors.Is(err, unix.ENOSYS) {
		if !p.Alive(pr) {
			return ErrNotSame
		}
		return unix.Kill(pr.PID, sig)
	}
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil
		}
		return err
	}
	defer unix.Close(fd)
	if !p.Alive(pr) {
		return ErrNotSame
	}
	err = unix.PidfdSendSignal(fd, sig, nil, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}

var _ Procs = (*ProcFS)(nil)
