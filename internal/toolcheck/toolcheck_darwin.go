//go:build darwin

package toolcheck

import (
	"debug/macho"
	"errors"
	"fmt"
	"io"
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

// Trusted checks the program at path: it is a regular executable, and it,
// every Mach-O library it loads (recursively) and every directory up to /
// are owned by root and not writable by group or others. Links are checked
// hop by hop: each link and the directories that hold it pass the same test,
// so the path the caller runs cannot be pointed elsewhere after the check.
// Libraries under /usr/lib and /System/Library are part of the signed system
// volume and the dyld shared cache, and are not on disk to check. A library
// named through @rpath, @loader_path or @executable_path is refused: where it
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

// maxHops bounds the links followed for one path.
const maxHops = 40

// resolveOwned follows the links of p one hop at a time. For every hop the
// path itself (a link or the final file) and the directories above it, both
// as written and with their own links resolved, pass ownedChain. It returns
// the final path.
func resolveOwned(p string, owners map[uint32]bool) (string, error) {
	for hop := 0; hop < maxHops; hop++ {
		if err := ownedChain(p, owners); err != nil {
			return "", err
		}
		dir, err := filepath.EvalSymlinks(filepath.Dir(p))
		if err != nil {
			return "", err
		}
		if err := ownedChain(dir, owners); err != nil {
			return "", err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			return filepath.Join(dir, filepath.Base(p)), nil
		}
		t, err := os.Readlink(p)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(t) {
			t = filepath.Join(filepath.Dir(p), t)
		}
		p = filepath.Clean(t)
	}
	return "", fmt.Errorf("%s: more than %d links", p, maxHops)
}

func checkFile(path string, owners map[uint32]bool, seen map[string]bool, exe bool) error {
	real, err := resolveOwned(path, owners)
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

// Code signature layout (xnu osfmk/kern/cs_blobs.h); the blobs are big-endian.
const (
	lcCodeSignature  = 0x1d
	csMagicSuperBlob = 0xfade0cc0
	csMagicCodeDir   = 0xfade0c02
	csSlotCodeDir    = 0
	csRuntime        = 0x10000
	maxSignature     = 16 << 20
)

// HardenedRuntime reports whether the Mach-O program at path is signed with
// the hardened runtime (CS_RUNTIME in the code directory flags): dyld then
// ignores DYLD_* variables, and another process of the user cannot load code
// into it. For a universal binary every architecture must have it.
func HardenedRuntime(path string) (bool, error) {
	r, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer r.Close()
	if ff, err := macho.NewFatFile(r); err == nil {
		for _, a := range ff.Arches {
			ok, err := runtimeFlag(a.File, r, int64(a.Offset))
			if err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	}
	f, err := macho.NewFile(r)
	if err != nil {
		return false, fmt.Errorf("not a Mach-O file: %w", err)
	}
	return runtimeFlag(f, r, 0)
}

// runtimeFlag reads the code directory flags of one architecture that
// starts at base in r. An unsigned file is false without an error.
func runtimeFlag(f *macho.File, r io.ReaderAt, base int64) (bool, error) {
	var off, size uint32
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) >= 16 && f.ByteOrder.Uint32(raw[0:4]) == lcCodeSignature {
			off, size = f.ByteOrder.Uint32(raw[8:12]), f.ByteOrder.Uint32(raw[12:16])
		}
	}
	if size == 0 {
		return false, nil
	}
	if size > maxSignature {
		return false, errors.New("code signature too large")
	}
	sig := make([]byte, size)
	// dataoff is relative to the start of this architecture.
	if _, err := r.ReadAt(sig, base+int64(off)); err != nil {
		return false, fmt.Errorf("code signature: %w", err)
	}
	return codeDirRuntime(sig)
}

// codeDirRuntime parses a code signature super blob and returns the
// CS_RUNTIME flag of its code directory.
func codeDirRuntime(sig []byte) (bool, error) {
	be := func(b []byte) uint32 { return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) }
	if len(sig) < 12 || be(sig[0:4]) != csMagicSuperBlob {
		return false, errors.New("code signature: not a super blob")
	}
	n := be(sig[8:12])
	if n > 64 || 12+int(n)*8 > len(sig) {
		return false, errors.New("code signature: bad blob count")
	}
	for i := 0; i < int(n); i++ {
		e := sig[12+i*8:]
		if be(e[0:4]) != csSlotCodeDir {
			continue
		}
		o := int(be(e[4:8]))
		if o < 0 || o+16 > len(sig) || be(sig[o:o+4]) != csMagicCodeDir {
			return false, errors.New("code signature: bad code directory")
		}
		return be(sig[o+12:o+16])&csRuntime != 0, nil
	}
	return false, errors.New("code signature: no code directory")
}

// libsToCheck drops system libraries and refuses relative ones.
func libsToCheck(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		switch {
		case strings.HasPrefix(n, "/usr/lib/"), strings.HasPrefix(n, "/System/Library/"):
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
