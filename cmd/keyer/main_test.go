package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/spasontis/keyer/internal/app"
	"github.com/spasontis/keyer/internal/platform"
)

func TestDispatchUsage(t *testing.T) {
	a := &app.App{P: platform.Unimplemented{Name: "test"}, Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}
	bad := [][]string{
		nil,
		{"no-such"},
		{"open"},
		{"open", "a", "b"},
		{"open", "a", "--password", "secret"},
		{"open", "a", "--pin=1234"},
		{"open", "a", "--if-closed=yes"},
		{"run"},
		{"close", "a", "b"},
		{"slot", "move", "a", "b"},
		{"key", "remove", "a"},
		{"key", "add"},
		{"requests", "x"},
		{"requests", "--follow"},
		{"askpass", "a", "b"},
		{"key", "add", "a", "b"},
		{"key", "add", "a", "--phrase"},
		{"init", "a", "--phrase"},
		{"check", "--key"},
		{"watch", "extra"},
		{"gpg"},
		{"gpg", "sign"},
		{"gpg", "public", "extra"},
		{"gpg", "public", "--generation"},
		{"gpg", "public", "--generation", "0"},
		{"gpg", "public", "--generation", "x"},
		{"gpg", "open", "a", "b"},
		{"gpg", "close", "a", "b"},
		{"gpg", "close", "a", "--phrase"},
		{"gpg", "close", "a", "--key", "yk1"},
		{"gpg", "public", "--key"},
		{"gpg", "open", "a", "--passphrase", "x"},
	}
	for _, args := range bad {
		if err := dispatch(context.Background(), a, args, &bytes.Buffer{}); !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
	// Valid arguments reach the command: the platform stub refuses.
	if err := dispatch(context.Background(), a, []string{"open", "a", "--phrase"}, &bytes.Buffer{}); errors.Is(err, errUsage) || err == nil {
		t.Fatalf("open --phrase: %v", err)
	}
	for _, args := range [][]string{{"open", "a", "--if-closed"}, {"run", "a/b"}, {"run", "b", "--x"},
		{"gpg", "public", "--phrase", "--generation", "2"}, {"gpg", "open", "a", "--pin"}, {"gpg", "close", "a"},
		{"gpg", "open"}, {"gpg", "open", "--generation", "2"}, {"gpg", "close"}} {
		if err := dispatch(context.Background(), a, args, &bytes.Buffer{}); errors.Is(err, errUsage) || err == nil {
			t.Errorf("%q: %v", args, err)
		}
	}
}

func TestArgsAskpassName(t *testing.T) {
	got := args([]string{"/home/u/.local/bin/keyer-askpass", "Confirm user presence"})
	if len(got) != 2 || got[0] != "askpass" || got[1] != "Confirm user presence" {
		t.Fatalf("%q", got)
	}
	if got := args([]string{"keyer-askpass.exe"}); len(got) != 1 || got[0] != "askpass" {
		t.Fatalf("%q", got)
	}
	if got := args([]string{"keyer", "status"}); len(got) != 1 || got[0] != "status" {
		t.Fatalf("%q", got)
	}
	// keyer-ssh passes the ssh arguments as is, flags included.
	if got := args([]string{"/opt/k/keyer-ssh", "-o", "SendEnv=GIT_PROTOCOL", "git@h", "git-upload-pack 'r'"}); len(got) != 5 || got[0] != "ssh" || got[1] != "-o" || got[4] != "git-upload-pack 'r'" {
		t.Fatalf("%q", got)
	}
	// A link named ssh is keyer ssh.
	if got := args([]string{"/home/u/agent-bin/ssh", "feeds-prod", "uptime"}); len(got) != 3 || got[0] != "ssh" || got[1] != "feeds-prod" {
		t.Fatalf("%q", got)
	}
}
