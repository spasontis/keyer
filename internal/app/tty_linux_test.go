package app

import (
	"bytes"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// openPTY returns a pseudo-terminal pair in the temporary test session.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("pseudo-terminal unavailable: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		m.Close()
		t.Skipf("unlockpt: %v", err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		m.Close()
		t.Skipf("ptsname: %v", err)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		t.Skipf("open pts: %v", err)
	}
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}

// Terminal input: echo is off during the read and restored after it, the
// terminal driver applies Backspace editing, the secret does not reach the output.
func TestReadSecretTerminal(t *testing.T) {
	master, slave := openPTY(t)
	before, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	if before.Lflag&unix.ECHO == 0 {
		t.Fatal("pseudo-terminal echo off before the test")
	}
	echoed := make(chan []byte, 1)
	go func() {
		var all []byte
		buf := make([]byte, 256)
		for {
			n, err := master.Read(buf)
			all = append(all, buf[:n]...)
			if err != nil {
				echoed <- all
				return
			}
		}
	}()
	errOut := &bytes.Buffer{}
	a := &App{In: slave, Err: errOut}
	go func() {
		// Input after echo is off: wait for the mode change.
		for i := 0; i < 200; i++ {
			tt, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if err == nil && tt.Lflag&unix.ECHO == 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		master.Write([]byte("TAJNA-abc\x7fd\n"))
	}()
	b, err := a.readSecret("Phrase: ", 64)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(b.Bytes()); got != "TAJNA-abd" {
		t.Fatalf("read %q", got)
	}
	b.Destroy()
	after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	if after.Lflag != before.Lflag || after.Iflag != before.Iflag {
		t.Fatalf("terminal mode not restored: lflag %#x -> %#x", before.Lflag, after.Lflag)
	}
	if !bytes.Contains(errOut.Bytes(), []byte("Phrase: ")) {
		t.Fatal("prompt not printed")
	}
	slave.Close()
	time.Sleep(50 * time.Millisecond)
	master.Close()
	select {
	case out := <-echoed:
		if bytes.Contains(out, []byte("TAJNA")) {
			t.Fatalf("secret echoed to the terminal: %q", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("terminal output read did not finish")
	}
}

func TestReadSecretTooLong(t *testing.T) {
	a := &App{In: bytes.NewReader([]byte("0123456789\n")), Err: &bytes.Buffer{}}
	if _, err := a.readSecret("", 5); err == nil {
		t.Fatal("long input accepted")
	}
	a = &App{In: bytes.NewReader([]byte("abc\r\n")), Err: &bytes.Buffer{}}
	b, err := a.readSecret("", 5)
	if err != nil || string(b.Bytes()) != "abc" {
		t.Fatalf("%q %v", b.Bytes(), err)
	}
}
