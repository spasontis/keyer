package config

import (
	"strings"
	"testing"
)

func TestWindowsLayout(t *testing.T) {
	l, err := WindowsLayout(`C:\Users\example\AppData\Local`)
	if err != nil {
		t.Fatal(err)
	}
	want := `C:\Users\example\AppData\Local\keyer`
	if l.Data != want || l.State != want || l.Config != want || l.Run != want+`\.run` {
		t.Fatalf("%+v", l)
	}
	if l.Journal() != want+`\journal.log` || l.Keys() != want+`\keys.json` || l.Socket() != want+`\.run\watch.sock` {
		t.Fatalf("file paths: %s %s %s", l.Journal(), l.Keys(), l.Socket())
	}
	// .run cannot be a place: the name starts with a dot.
	if ValidPlace(".run") == nil {
		t.Fatal("socket directory matches a valid place name")
	}
}

func TestWindowsLayoutRejects(t *testing.T) {
	for _, p := range []string{
		``, `keyer`, `C:`, `C:\`, `C:\Users\example\..\x`, `\\server\share\Local`,
		`C:\Users\` + strings.Repeat("é", 40) + `\AppData\Local`,
	} {
		if _, err := WindowsLayout(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}
