//go:build darwin

package toolcheck

import (
	"debug/macho"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrUnsafe means the program, a library it loads or a directory on the way
// could be replaced without root.
var ErrUnsafe = errors.New("not owned by root or writable by group or others")

// maxLibs bounds the library walk.
const maxLibs = 256

// Trusted checks the program at path: after resolving links it is a regular
// executable, it, every Mach-O library it loads (recursively) and every
// directory up to / are owned by root and not writable by group or others.
// Libraries under /usr/lib and /System are part of the signed system volume
// and the dyld shared cache, and are not on disk to check. A library named
// through @rpath, @loader_path or @executable_path is refused: where it
// resolves to depends on load commands this check does not follow.
func Trusted(path string) error {
	return check(path, map[uint32]bool{0: true})
}

// check is Trusted with the set of allowed owners; tests add their own uid.
func check(path string, owners map[uint32]bool) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s: path is not absolute", path)
	}
	seen := map[string]bool{}
	return checkFile(path, owners, seen, true)
}

func checkFile(path string, owners map[uint32]bool, seen map[string]bool, exe bool) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if seen[real] {
		return nil
	}
	if len(seen) >= maxLibs {
		return fmt.Errorf("%s: more than %d libraries", path, maxLibs)
	}
	seen[real] = true
	fi, err := os.Stat(real)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", real)
	}
	if exe && fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", real)
	}
	if err := ownedChain(real, owners); err != nil {
		return err
	}
	libs, err := imports(real)
	if err != nil {
		return fmt.Errorf("%s: %w", real, err)
	}
	for _, l := range libs {
		if err := checkFile(l, owners, seen, false); err != nil {
			return fmt.Errorf("%s loads %w", real, err)
		}
	}
	return nil
}

// ownedChain checks p and every directory above it up to /.
func ownedChain(p string, owners map[uint32]bool) error {
	for {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || !owners[st.Uid] || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s: %w", p, ErrUnsafe)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return nil
		}
		p = parent
	}
}

// imports returns the libraries to check from the Mach-O load commands of
// the file at p; for a universal binary, from every architecture.
func imports(p string) ([]string, error) {
	var names []string
	if ff, err := macho.OpenFat(p); err == nil {
		defer ff.Close()
		for _, a := range ff.Arches {
			l, err := dylibLoads(a.File)
			if err != nil {
				return nil, err
			}
			names = append(names, l...)
		}
	} else {
		f, err := macho.Open(p)
		if err != nil {
			return nil, fmt.Errorf("not a Mach-O file: %w", err)
		}
		defer f.Close()
		if names, err = dylibLoads(f); err != nil {
			return nil, err
		}
	}
	return libsToCheck(names)
}

// Load commands that name a library dyld loads. debug/macho parses only
// LC_LOAD_DYLIB; weak, re-exported, lazy and upward libraries load as well.
const (
	lcLoadDylib     = 0xc
	lcLoadWeakDylib = 0x18 | 0x80000000
	lcReexportDylib = 0x1f | 0x80000000
	lcLazyLoadDylib = 0x20
	lcLoadUpward    = 0x23 | 0x80000000
)

// dylibLoads returns the library names from every library load command.
func dylibLoads(f *macho.File) ([]string, error) {
	var out []string
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) < 12 {
			return nil, errors.New("short load command")
		}
		switch f.ByteOrder.Uint32(raw[0:4]) {
		case lcLoadDylib, lcLoadWeakDylib, lcReexportDylib, lcLazyLoadDylib, lcLoadUpward:
		default:
			continue
		}
		off := f.ByteOrder.Uint32(raw[8:12])
		if off < 12 || int(off) >= len(raw) {
			return nil, errors.New("bad library name offset")
		}
		name := raw[off:]
		if i := strings.IndexByte(string(name), 0); i >= 0 {
			name = name[:i]
		}
		out = append(out, string(name))
	}
	return out, nil
}

// libsToCheck drops system libraries and refuses relative ones.
func libsToCheck(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		switch {
		case strings.HasPrefix(n, "/usr/lib/"), strings.HasPrefix(n, "/System/"):
		case strings.HasPrefix(n, "@"):
			return nil, fmt.Errorf("library %s: relative library paths are not checked", n)
		case !filepath.IsAbs(n):
			return nil, fmt.Errorf("library %s: path is not absolute", n)
		default:
			out = append(out, n)
		}
	}
	return out, nil
}
