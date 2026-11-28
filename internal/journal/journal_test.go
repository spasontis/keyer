package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state", "journal.log")
	j, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []string{OpenRequest, OpenOK, CloseStart} {
		if err := j.Write(Entry{Event: ev, Place: "sessions"}); err != nil {
			t.Fatal(err)
		}
	}
	j.Close()
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
	}
	// Reopening continues the chain.
	j, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Write(Entry{Event: CloseDone}); err != nil {
		t.Fatal(err)
	}
	j.Close()
	data, _ := os.ReadFile(p)
	if _, err := Verify(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(data, []byte("\n")); n != 4 {
		t.Fatalf("lines %d", n)
	}
	if !bytes.Contains(data, []byte(`"pid":`)) || !bytes.Contains(data, []byte(`"time":`)) {
		t.Fatal("missing pid or time")
	}
}

func TestTamper(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal.log")
	j, _ := Open(p)
	j.Write(Entry{Event: OpenRequest, Place: "a"})
	j.Write(Entry{Event: OpenOK, Place: "a"})
	j.Write(Entry{Event: CloseDone})
	j.Close()
	data, _ := os.ReadFile(p)
	lines := strings.SplitAfter(string(data), "\n")
	cases := map[string]string{
		"line edited":   strings.Replace(string(data), `"place":"a"`, `"place":"b"`, 1),
		"line removed":  lines[0] + lines[2],
		"lines swapped": lines[1] + lines[0] + lines[2],
		"line inserted": lines[0] + `{"event":"open-ok","prev":"00"}` + "\n" + lines[1] + lines[2],
	}
	for name, s := range cases {
		if _, err := Verify(strings.NewReader(s)); !errors.Is(err, ErrChain) {
			t.Errorf("%s: %v", name, err)
		}
		os.WriteFile(p, []byte(s), 0o600)
		if _, err := Open(p); err == nil {
			t.Errorf("%s: modified journal opened for writing", name)
		}
	}
}

func TestNoSecretsFields(t *testing.T) {
	// A journal line has only the listed fields: no room for a secret.
	p := filepath.Join(t.TempDir(), "journal.log")
	j, _ := Open(p)
	j.Write(Entry{Event: OpenRequest, Place: "a", Slot: "key-1", Cred: "0123abcd"})
	j.Close()
	data, _ := os.ReadFile(p)
	for _, f := range []string{"salt", "hmac", "password", "phrase", "secret"} {
		if bytes.Contains(data, []byte(f)) {
			t.Fatalf("field %s in the journal", f)
		}
	}
}

func TestRelativePath(t *testing.T) {
	if _, err := Open("journal.log"); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestTwoWriters(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal.log")
	a, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	for _, j := range []*Journal{a, b} {
		go func(j *Journal) {
			for i := 0; i < 50; i++ {
				if err := j.Write(Entry{Event: CloseStep}); err != nil {
					t.Error(err)
				}
			}
			done <- struct{}{}
		}(j)
	}
	<-done
	<-done
	a.Close()
	b.Close()
	data, _ := os.ReadFile(p)
	if _, err := Verify(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(data, []byte("\n")); n != 100 {
		t.Fatalf("lines %d", n)
	}
}
