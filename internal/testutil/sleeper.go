// Package testutil holds helpers shared by tests.
package testutil

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

// sleeperSrc sleeps for os.Args[1] seconds; with
// KEYER_SLEEPER_IGNORE_TERM=1 it ignores SIGTERM. A standalone binary is used
// instead of a copy of the system sleep: on multicall coreutils builds the
// copy dispatches on its own file name and exits at once.
const sleeperSrc = `package main

import (
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	// The Go runtime does not keep an inherited SIG_IGN for SIGTERM, so a
	// stubborn process is requested through the environment.
	if os.Getenv("KEYER_SLEEPER_IGNORE_TERM") == "1" {
		signal.Ignore(syscall.SIGTERM)
	}
	n := 30
	if len(os.Args) > 1 {
		if v, err := strconv.Atoi(os.Args[1]); err == nil {
			n = v
		}
	}
	time.Sleep(time.Duration(n) * time.Second)
}
`

var (
	once  sync.Once
	built string
	berr  error
)

func build() {
	dir, err := os.MkdirTemp("", "keyer-sleeper-")
	if err != nil {
		berr = err
		return
	}
	src := filepath.Join(dir, "main.go")
	if berr = os.WriteFile(src, []byte(sleeperSrc), 0o600); berr != nil {
		return
	}
	out := filepath.Join(dir, "sleeper")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", out, src)
	cmd.Env = append(os.Environ(), "GOFLAGS=", "CGO_ENABLED=0", "GO111MODULE=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		berr = &buildError{err: err, out: string(b)}
		return
	}
	built = out
}

type buildError struct {
	err error
	out string
}

func (e *buildError) Error() string { return e.err.Error() + ": " + e.out }

// Sleeper writes a sleeping program to dst with mode 0700.
func Sleeper(t testing.TB, dst string) {
	t.Helper()
	once.Do(build)
	if berr != nil {
		t.Fatalf("sleeper build: %v", berr)
	}
	b, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o700); err != nil {
		t.Fatal(err)
	}
}
