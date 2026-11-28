//go:build darwin

package closer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// LsofPath — the system lsof.
const LsofPath = "/usr/sbin/lsof"

// szomb — SZOMB from sys/proc.h: the process exited and was not reaped by its parent.
const szomb = 5

// DarwinProcs — processes of the current uid on macOS. List and uid from sysctl
// kern.proc.uid, program path from kern.procargs2, file holders from lsof.
// The Keyer process itself is not returned.
type DarwinProcs struct {
	// Lsof — absolute path of lsof; empty means LsofPath.
	Lsof string
}

var _ Procs = DarwinProcs{}

type kproc struct {
	pid  int
	exe  string
	zomb bool
}

func ownUID() uint32 { return uint32(os.Getuid()) }

// own — a process of the current user: effective and real uid match
// uid Keyer.
func own(k *unix.KinfoProc) bool {
	uid := ownUID()
	return k.Eproc.Ucred.Uid == uid && k.Eproc.Pcred.P_ruid == uid
}

func procExe(pid int) (string, error) {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", err
	}
	return ParseProcArgs2(b)
}

// lookup — pid of a process of the current uid, or an error.
func lookup(pid int) (kproc, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return kproc{}, err
	}
	if int(k.Proc.P_pid) != pid {
		return kproc{}, fmt.Errorf("pid %d: no such process", pid)
	}
	if !own(k) {
		return kproc{}, fmt.Errorf("pid %d: foreign uid", pid)
	}
	kp := kproc{pid: pid, zomb: k.Proc.P_stat == szomb}
	if !kp.zomb {
		kp.exe, _ = procExe(pid)
	}
	return kp, nil
}

// Find — processes of the current uid whose program matches one of the paths.
func (DarwinProcs) Find(ctx context.Context, exes []string) ([]Proc, error) {
	m := newExeMatcher(exes, filepath.EvalSymlinks)
	if len(m.want) == 0 {
		return nil, nil
	}
	list, err := unix.SysctlKinfoProcSlice("kern.proc.uid", int(ownUID()))
	if err != nil {
		return nil, fmt.Errorf("kern.proc.uid: %w", err)
	}
	self := os.Getpid()
	var out []Proc
	for i := range list {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		k := &list[i]
		pid := int(k.Proc.P_pid)
		if pid <= 1 || pid == self || !own(k) || k.Proc.P_stat == szomb {
			continue
		}
		exe, err := procExe(pid)
		if err != nil {
			continue // the process exited between calls
		}
		if w := m.match(exe, filepath.EvalSymlinks); w != "" {
			out = append(out, Proc{PID: pid, Exe: exe})
		}
	}
	return out, nil
}

// Holders — processes of the current uid with open files or a working directory
// inside dir, via lsof.
func (p DarwinProcs) Holders(ctx context.Context, dir string) ([]Proc, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("directory is not absolute: %q", dir)
	}
	lsof := p.Lsof
	if lsof == "" {
		lsof = LsofPath
	}
	if !filepath.IsAbs(lsof) {
		return nil, fmt.Errorf("lsof path is not absolute: %q", lsof)
	}
	cmd := exec.CommandContext(ctx, lsof, LsofHoldersArgs(dir, isMountRoot(dir))...)
	cmd.Env = []string{"LC_ALL=C"}
	var stdout bytes.Buffer
	errw := &limitedBuf{}
	cmd.Stdout = &stdout
	cmd.Stderr = errw
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		var ee *exec.ExitError
		// lsof exits with code 1 when nothing is found; it is an error only when
		// there is also a message.
		if !errors.As(err, &ee) || ee.ExitCode() != 1 || strings.TrimSpace(string(errw.b)) != "" {
			return nil, fmt.Errorf("lsof: %w: %s", err, strings.TrimSpace(string(errw.b)))
		}
	}
	pids, err := ParsePIDs(stdout.Bytes())
	if err != nil {
		return nil, err
	}
	self := os.Getpid()
	var out []Proc
	for _, pid := range pids {
		if pid <= 1 || pid == self {
			continue
		}
		kp, err := lookup(pid)
		if err != nil || kp.zomb {
			continue // foreign uid or already exited
		}
		out = append(out, Proc{PID: pid, Exe: kp.exe})
	}
	return out, nil
}

// isMountRoot — dir is the root of a mounted file system.
func isMountRoot(dir string) bool {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	var st unix.Statfs_t
	if err := unix.Statfs(real, &st); err != nil {
		return false
	}
	return unix.ByteSliceToString(st.Mntonname[:]) == real
}

// same — the process is alive, owned by the current user and runs the same program.
func same(p Proc) bool {
	if p.PID <= 1 || p.PID == os.Getpid() {
		return false
	}
	kp, err := lookup(p.PID)
	if err != nil || kp.zomb {
		return false
	}
	return p.Exe == "" || kp.exe == p.Exe
}

func signal(p Proc, sig syscall.Signal) error {
	if !same(p) {
		return nil // exited or the pid was reused by another program
	}
	err := unix.Kill(p.PID, sig)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}

// Terminate — SIGTERM.
func (DarwinProcs) Terminate(p Proc) error { return signal(p, unix.SIGTERM) }

// Kill — SIGKILL.
func (DarwinProcs) Kill(p Proc) error { return signal(p, unix.SIGKILL) }

// Alive — the process is alive and runs the same program.
func (DarwinProcs) Alive(p Proc) bool { return same(p) }
