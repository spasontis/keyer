package closer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Restart Manager (restartmanager.h): holders of files inside the mount point.
var (
	modRstrtmgr             = windows.NewLazySystemDLL("rstrtmgr.dll")
	procRmStartSession      = modRstrtmgr.NewProc("RmStartSession")
	procRmRegisterResources = modRstrtmgr.NewProc("RmRegisterResources")
	procRmGetList           = modRstrtmgr.NewProc("RmGetList")
	procRmEndSession        = modRstrtmgr.NewProc("RmEndSession")
)

const (
	rmSessionKeyLen = 32 // CCH_RM_SESSION_KEY
	rmMaxAppName    = 255
	rmMaxSvcName    = 63
	rmBatch         = 256
	errorMoreData   = 234
)

// rmUniqueProcess — RM_UNIQUE_PROCESS.
type rmUniqueProcess struct {
	PID       uint32
	StartTime windows.Filetime
}

// rmProcessInfo — RM_PROCESS_INFO, 668 bytes.
type rmProcessInfo struct {
	Process     rmUniqueProcess
	AppName     [rmMaxAppName + 1]uint16
	ServiceName [rmMaxSvcName + 1]uint16
	AppType     uint32
	AppStatus   uint32
	SessionID   uint32
	Restartable int32
}

// holderFiles — regular files inside dir, at most max. A read error
// on a subdirectory skips that subdirectory.
func holderFiles(ctx context.Context, dir string, max int) ([]string, error) {
	var out []string
	stop := errors.New("limit")
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			if d != nil && d.IsDir() && p != dir {
				return fs.SkipDir
			}
			if p == dir {
				return err
			}
			return nil
		}
		if d.Type().IsRegular() {
			out = append(out, p)
			if len(out) >= max {
				return stop
			}
		}
		return nil
	})
	if errors.Is(err, stop) {
		err = nil
	}
	return out, err
}

// rmHolders — pids of processes holding files inside dir, via Restart
// Manager. With more than max files, the first max are checked; remaining holders
// are handled by the forced unmount.
func rmHolders(ctx context.Context, dir string, max int) ([]uint32, error) {
	for _, p := range []*windows.LazyProc{procRmStartSession, procRmRegisterResources, procRmGetList, procRmEndSession} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("Restart Manager: %w", err)
		}
	}
	files, err := holderFiles(ctx, dir, max)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil
	}
	var session uint32
	var key [rmSessionKeyLen + 1]uint16
	if r, _, _ := procRmStartSession.Call(uintptr(unsafe.Pointer(&session)), 0, uintptr(unsafe.Pointer(&key[0]))); r != 0 {
		return nil, fmt.Errorf("RmStartSession: %w", windows.Errno(r))
	}
	defer procRmEndSession.Call(uintptr(session))

	for i := 0; i < len(files); i += rmBatch {
		j := i + rmBatch
		if j > len(files) {
			j = len(files)
		}
		names := make([]*uint16, 0, j-i)
		for _, f := range files[i:j] {
			p, err := windows.UTF16PtrFromString(f)
			if err != nil {
				continue
			}
			names = append(names, p)
		}
		if len(names) == 0 {
			continue
		}
		r, _, _ := procRmRegisterResources.Call(uintptr(session), uintptr(len(names)), uintptr(unsafe.Pointer(&names[0])), 0, 0, 0, 0)
		runtime.KeepAlive(names)
		if r != 0 {
			return nil, fmt.Errorf("RmRegisterResources: %w", windows.Errno(r))
		}
	}

	infos := make([]rmProcessInfo, 16)
	for attempt := 0; attempt < 4; attempt++ {
		var needed uint32
		count := uint32(len(infos))
		var reasons uint32
		r, _, _ := procRmGetList.Call(uintptr(session), uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&count)),
			uintptr(unsafe.Pointer(&infos[0])), uintptr(unsafe.Pointer(&reasons)))
		switch r {
		case 0:
			out := make([]uint32, 0, count)
			for _, in := range infos[:count] {
				out = append(out, in.Process.PID)
			}
			return out, nil
		case errorMoreData:
			infos = make([]rmProcessInfo, needed+8)
		default:
			return nil, fmt.Errorf("RmGetList: %w", windows.Errno(r))
		}
	}
	return nil, errors.New("RmGetList: holder list changes faster than it can be polled")
}
