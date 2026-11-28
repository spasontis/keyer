//go:build darwin

package closer

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcArgs2(t *testing.T) {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, 2)
	b = append(b, "/Applications/Exämple.app/Contents/MacOS/Exämple\x00\x00\x00Exämple\x00--flag\x00"...)
	exe, err := ParseProcArgs2(b)
	if err != nil || exe != "/Applications/Exämple.app/Contents/MacOS/Exämple" {
		t.Fatalf("%q %v", exe, err)
	}
	for _, bad := range [][]byte{nil, {1, 0, 0, 0}, {1, 0, 0, 0, 0, 'x'}, {0xff, 0xff, 0xff, 0xff, '/', 0}} {
		if _, err := ParseProcArgs2(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestParsePIDs(t *testing.T) {
	got, err := ParsePIDs([]byte("123\n456\n123\n\n"))
	if err != nil || len(got) != 2 || got[0] != 123 || got[1] != 456 {
		t.Fatalf("%v %v", got, err)
	}
	if ids, err := ParsePIDs(nil); err != nil || len(ids) != 0 {
		t.Fatal("empty output")
	}
	for _, bad := range []string{"p123\n", "-1\n", "0\n", "12 13\n"} {
		if _, err := ParsePIDs([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestExeMatcher(t *testing.T) {
	links := map[string]string{
		"/opt/example/bin/client":                          "/opt/example/libexec/client-1.2",
		"/Applications/Exämple.app/Contents/MacOS/Exämple": "/Applications/Exämple.app/Contents/MacOS/Exämple",
	}
	resolve := func(p string) (string, error) {
		if r, ok := links[p]; ok {
			return r, nil
		}
		return "", os.ErrNotExist
	}
	m := newExeMatcher([]string{"/opt/example/bin/client", "relative/client", "/Applications/Exämple.app/Contents/MacOS/Exämple"}, resolve)
	cases := map[string]string{
		"/opt/example/bin/client":                           "/opt/example/bin/client",
		"/opt/example/libexec/client-1.2":                   "/opt/example/bin/client",
		"/opt/example/bin/../bin/client":                    "/opt/example/bin/client",
		"/Applications/Exämple.app/Contents/MacOS/Exämple":  "/Applications/Exämple.app/Contents/MacOS/Exämple",
		"/Applications/Exämple.app/Contents/MacOS/Exämple2": "",
		"client":           "",
		"relative/client":  "",
		"/usr/bin/example": "",
	}
	for exe, want := range cases {
		if got := m.match(exe, resolve); got != want {
			t.Errorf("%s: %q, want %q", exe, got, want)
		}
	}
}

func TestLsofHoldersArgs(t *testing.T) {
	if got := strings.Join(LsofHoldersArgs("/v/mnt", true), " "); got != "-w -t +f -- /v/mnt" {
		t.Fatal(got)
	}
	if got := strings.Join(LsofHoldersArgs("/v/mnt", false), " "); got != "-w -t +D /v/mnt" {
		t.Fatal(got)
	}
}

func TestScreenLockErr(t *testing.T) {
	cases := map[string]error{
		"2026-11-28 10:00:00.000 sysadminctl[1:2] screenLock delay is immediate\n": nil,
		"sysadminctl[1:2] screenLock is off\n":                                     ErrScreenLockOff,
		"sysadminctl[1:2] screenLock delay is 300 seconds\n":                       ErrScreenLockDelayed,
		"sysadminctl[1:2] screenLock delay is 0 seconds\n":                         nil,
		"usage: sysadminctl\n":                                                     ErrScreenLockUnknown,
		"sysadminctl[1:2] screenLockStatus: immediate\n":                           ErrScreenLockUnknown,
	}
	for out, want := range cases {
		if err := ScreenLockErr([]byte(out)); !errors.Is(err, want) || (want == nil && err != nil) {
			t.Errorf("%q: %v", out, err)
		}
	}
}

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// Fake pmset and sysadminctl log calls to a file in the test directory.
func TestPMSetLocker(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	pm := script(t, dir, "pmset", "echo \"pmset $*\" >> '"+log+"'\n")
	saOK := script(t, dir, "sa-ok", "echo 'screenLock delay is immediate' >&2\n")
	saOff := script(t, dir, "sa-off", "echo 'screenLock is off' >&2\n")
	ctx := context.Background()
	if err := (PMSetLocker{PMSet: pm, Sysadminctl: saOK}).Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := (PMSetLocker{PMSet: pm, Sysadminctl: saOff}).Lock(ctx); !errors.Is(err, ErrScreenLockOff) {
		t.Fatalf("password disabled: %v", err)
	}
	// No sysadminctl or unparsed output: the lock is not confirmed.
	if err := (PMSetLocker{PMSet: pm, Sysadminctl: filepath.Join(dir, "missing")}).Lock(ctx); !errors.Is(err, ErrScreenLockUnknown) {
		t.Fatalf("no sysadminctl: %v", err)
	}
	saOdd := script(t, dir, "sa-odd", "echo 'Screen: immediately' >&2\n")
	if err := (PMSetLocker{PMSet: pm, Sysadminctl: saOdd}).Check(ctx); !errors.Is(err, ErrScreenLockUnknown) {
		t.Fatalf("unparsed output: %v", err)
	}
	b, _ := os.ReadFile(log)
	if strings.Count(string(b), "pmset displaysleepnow\n") != 3 {
		t.Fatalf("calls: %q", b)
	}
	bad := script(t, dir, "pmset-bad", "exit 2\n")
	if err := (PMSetLocker{PMSet: bad, Sysadminctl: saOK}).Lock(ctx); err == nil {
		t.Fatal("pmset failure gave no error")
	}
}
