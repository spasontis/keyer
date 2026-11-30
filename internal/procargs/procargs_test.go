package procargs

import (
	"os"
	"reflect"
	"runtime"
	"testing"
)

func TestParseProcArgs2(t *testing.T) {
	b := []byte{3, 0, 0, 0}
	b = append(b, "/opt/bin/ssh\x00\x00\x00ssh\x00-T\x00git@host\x00HOME=/x\x00"...)
	got, err := parseProcArgs2(b)
	if err != nil || !reflect.DeepEqual(got, []string{"ssh", "-T", "git@host"}) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := parseProcArgs2([]byte{5, 0, 0, 0, 'x', 0, 'a', 0}); err == nil {
		t.Fatal("truncated buffer accepted")
	}
}

func TestParseCmdline(t *testing.T) {
	if got := parseCmdline([]byte("ssh\x00-p\x0022\x00host\x00")); !reflect.DeepEqual(got, []string{"ssh", "-p", "22", "host"}) {
		t.Fatalf("%q", got)
	}
}

func TestOfSelf(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip()
	}
	got, err := Of(os.Getpid())
	if err != nil || len(got) != len(os.Args) || got[0] != os.Args[0] {
		t.Fatalf("%q %v", got, err)
	}
}
