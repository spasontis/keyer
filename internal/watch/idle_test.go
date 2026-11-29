package watch

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestParseMutterIdle(t *testing.T) {
	good := map[string]time.Duration{
		"(uint64 29484,)\n":       29484 * time.Millisecond,
		"(uint64 0,)":             0,
		"  (uint64 3600000,)  \n": time.Hour,
	}
	for in, want := range good {
		got, err := ParseMutterIdle([]byte(in))
		if err != nil || got != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "(uint32 5,)", "(uint64 -1,)", "(uint64 5)", "uint64 5", "(uint64 99999999999999999999,)",
		"Error: GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown: The name is not activatable"} {
		if _, err := ParseMutterIdle([]byte(in)); !errors.Is(err, ErrIdle) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestParseIORegIdle(t *testing.T) {
	out := `+-o IOHIDSystem  <class IOHIDSystem, id 0x1000002f1, registered, matched, active, busy 0 (0 ms), retain 22>
    {
      "IOClass" = "IOHIDSystem"
      "HIDParameters" = {"HIDClickTime"=500000000}
      "HIDIdleTime" = 4529083125
      "IOProviderClass" = "IOResources"
    }
`
	got, err := ParseIORegIdle([]byte(out))
	if err != nil || got != 4529083125*time.Nanosecond {
		t.Fatalf("%v, %v", got, err)
	}
	two := "\"HIDIdleTime\" = 9000000000\r\n | \"HIDIdleTime\" = 2000000000\n"
	if got, err := ParseIORegIdle([]byte(two)); err != nil || got != 2*time.Second {
		t.Fatalf("two objects: %v, %v", got, err)
	}
	for _, in := range []string{"", "+-o IOHIDSystem  <class IOHIDSystem>\n    {\n    }\n",
		`"HIDIdleTime" = <00e1f50500000000>`, `"HIDIdleTime" = 999999999999999999999`} {
		if _, err := ParseIORegIdle([]byte(in)); !errors.Is(err, ErrIdle) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestIdleFromTicks(t *testing.T) {
	if got := IdleFromTicks(5000, 2000); got != 3*time.Second {
		t.Fatal(got)
	}
	// Tick counter wrapped after the last input.
	if got := IdleFromTicks(1000, 0xFFFFFFFF-999); got != 2*time.Second {
		t.Fatal(got)
	}
}

// TestIdleToolRuns runs the exec sources against a fake tool script.
func TestIdleToolRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script tool")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	tool := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!"+sh+"\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ctx := context.Background()
	if d, err := (MutterIdle{Path: tool("gdbus", `[ "$1" = call ] && echo '(uint64 1500,)'`)}).Idle(ctx); err != nil || d != 1500*time.Millisecond {
		t.Fatalf("gdbus: %v, %v", d, err)
	}
	if d, err := (IORegIdle{Path: tool("ioreg", `echo '      "HIDIdleTime" = 7000000000'`)}).Idle(ctx); err != nil || d != 7*time.Second {
		t.Fatalf("ioreg: %v, %v", d, err)
	}
	if _, err := (MutterIdle{Path: tool("fail", `exit 1`)}).Idle(ctx); err == nil {
		t.Fatal("failed tool accepted")
	}
	if _, err := (MutterIdle{Path: "gdbus"}).Idle(ctx); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := (MutterIdle{Path: tool("big", `head -c 70000 /dev/zero`)}).Idle(ctx); !errors.Is(err, ErrIdle) {
		t.Fatalf("large output: %v", err)
	}
}
