package platform

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type argvRunner struct {
	got []string
	err error
}

func (r *argvRunner) Run(_ context.Context, argv []string) error { r.got = argv; return r.err }

func TestPrompterArgs(t *testing.T) {
	got := NotifySendArgs("/usr/bin/notify-send")("test: touch the key")
	if strings.Join(got, "|") != "/usr/bin/notify-send|--app-name=Keyer|Keyer|test: touch the key" {
		t.Fatalf("notify-send %q", got)
	}
	got = OsascriptArgs("/usr/bin/osascript")(`a"b\c` + "\n")
	if len(got) != 3 || got[1] != "-e" || got[2] != `display notification "a\"b\\c" with title "Keyer"` {
		t.Fatalf("osascript %q", got)
	}
	r := &argvRunner{err: errors.New("exit 1")}
	p := CommandPrompter{Args: NotifySendArgs("/x/notify-send"), Runner: r}
	if err := p.Prompt(context.Background(), "t"); err == nil || r.got[0] != "/x/notify-send" {
		t.Fatalf("%v %q", err, r.got)
	}
	if pr, err := (Unimplemented{Name: "x"}).Prompter(); pr != nil || err != nil {
		t.Fatal("stub prompter")
	}
}
