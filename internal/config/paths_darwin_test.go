//go:build darwin

package config

import (
	"strings"
	"testing"
)

func TestDarwinLayout(t *testing.T) {
	l, err := DarwinLayout("/Users/example")
	if err != nil {
		t.Fatal(err)
	}
	want := Layout{
		Data:   "/Users/example/Library/Application Support/keyer",
		State:  "/Users/example/Library/Logs/keyer",
		Config: "/Users/example/Library/Application Support/keyer",
		Run:    "/Users/example/Library/Application Support/keyer/.run",
	}
	if l != want {
		t.Fatalf("layout %+v", l)
	}
	if l.Journal() != "/Users/example/Library/Logs/keyer/journal.log" {
		t.Fatal(l.Journal())
	}
	if ValidPlace(".run") == nil {
		t.Fatal("socket directory matches a valid place name")
	}
}

func TestDarwinLayoutRejects(t *testing.T) {
	for _, home := range []string{"", "Users/example", "/Users/example/", "/Users/../x", "/", "/Users/" + strings.Repeat("a", 60)} {
		if _, err := DarwinLayout(home); err == nil {
			t.Errorf("%q accepted", home)
		}
	}
}
