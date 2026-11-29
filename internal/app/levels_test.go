package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/vault"
)

func names(ps []planned) string {
	var out []string
	for _, p := range ps {
		out = append(out, p.name)
	}
	return strings.Join(out, ",")
}

func TestGroupByRank(t *testing.T) {
	ps := []planned{
		{name: "b", rank: 0, open: true}, {name: "closed", rank: rankClosed},
		{name: "a", rank: 0, open: true}, {name: "top", rank: 9, open: true},
		{name: "broken", rank: rankUnknown, open: true}, {name: "mid", rank: 3, open: true},
	}
	var got []string
	for _, g := range groupByRank(ps) {
		got = append(got, names(g))
	}
	if strings.Join(got, " | ") != "broken | top | mid | a,b | closed" {
		t.Fatalf("groups %q", got)
	}
}

func TestCascadeOf(t *testing.T) {
	ps := []planned{
		{name: "low", rank: 0, open: true}, {name: "low2", rank: 0, open: true},
		{name: "mid", rank: 3, open: true}, {name: "high", rank: 7, open: true},
		{name: "high-closed", rank: rankClosed}, {name: "broken", rank: rankUnknown, open: true},
	}
	cases := map[string]string{
		"low":     "mid,high,broken", // strictly above: low2 has the same level
		"mid":     "high,broken",
		"high":    "broken",
		"broken":  "mid,high", // unknown level of the target counts as 0
		"missing": "mid,high,broken",
	}
	for target, want := range cases {
		if got := names(cascadeOf(ps, target)); got != want {
			t.Errorf("%s: %q, expected %q", target, got, want)
		}
	}
	// A closed target counts as level 0.
	ps2 := append([]planned{{name: "c", rank: rankClosed}}, ps...)
	if got := names(cascadeOf(ps2, "c")); got != "mid,high,broken" {
		t.Errorf("closed target: %q", got)
	}
}

// levelEnv creates places with the given levels, opens them and writes
// their settings with extra fields.
func levelEnv(t *testing.T, levels map[string]string) *env {
	e := newEnv(t)
	e.setup()
	ctx := ctxT(t)
	for n := range levels {
		if n != "sessions" {
			e.p.auth.insert("dev1")
			e.must(e.a.Init(ctx, n, "key-1"))
		}
	}
	return e
}

func (e *env) openWith(name, extra string) {
	e.t.Helper()
	e.p.auth.insert("dev1")
	e.must(e.a.Open(ctxT(e.t), name, OpenOptions{}))
	mnt := e.fake(name).MountPoint()
	e.must(os.WriteFile(vault.SettingsPath(mnt), []byte(`{"format":1,"clients":[],"ssh":{}`+extra+`}`), 0o600))
}

func journalEntries(t *testing.T, e *env) []journal.Entry {
	t.Helper()
	data, err := os.ReadFile(e.p.layout.Journal())
	if err != nil {
		t.Fatal(err)
	}
	var out []journal.Entry
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		var en journal.Entry
		if err := json.Unmarshal(sc.Bytes(), &en); err != nil {
			t.Fatal(err)
		}
		out = append(out, en)
	}
	return out
}

// vaultOrder returns the places of vault close steps after the last
// close-start.
func vaultOrder(es []journal.Entry) string {
	var out []string
	for _, en := range es {
		if en.Event == journal.CloseStart {
			out = nil
		}
		if en.Event == journal.CloseStep && en.Step == "vault" {
			out = append(out, en.Place)
		}
	}
	return strings.Join(out, ",")
}

func TestCloseCascade(t *testing.T) {
	e := levelEnv(t, map[string]string{"sessions": "", "mid": "", "secret": ""})
	e.startWatcher()
	e.openWith("sessions", "")
	e.openWith("mid", `,"level":3`)
	e.openWith("secret", `,"level":7`)
	ctx := ctxT(t)

	e.must(e.a.Close(ctx, "mid"))
	if e.state("mid") != vault.StateClosed || e.state("secret") != vault.StateClosed {
		t.Fatal("mid or the level above it not closed")
	}
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("lower level closed")
	}
	es := journalEntries(t, e)
	if got := vaultOrder(es); got != "secret,mid" {
		t.Fatalf("vault order %q", got)
	}
	var cascade []journal.Entry
	for _, en := range es {
		if en.Event == journal.CloseCascade {
			cascade = append(cascade, en)
		}
	}
	if len(cascade) != 1 || cascade[0].Place != "secret" || cascade[0].Detail != "cascade from mid; keyer close mid" {
		t.Fatalf("cascade entries %+v", cascade)
	}
	if e.p.r.count("lock") != 0 {
		t.Fatal("place close locked the screen")
	}
	for _, en := range es {
		if strings.Contains(fmt.Sprintf("%+v", en), "level") && en.Event != journal.CloseCascade {
			t.Fatalf("settings data in the journal: %+v", en)
		}
	}

	// Close of the highest level closes nothing else.
	e.openWith("secret", `,"level":7`)
	e.must(e.a.Close(ctx, "secret"))
	if e.state("sessions") != vault.StateOpen {
		t.Fatal("close of the highest level closed a lower one")
	}
}

func TestCloseAllByLevel(t *testing.T) {
	e := levelEnv(t, map[string]string{"sessions": "", "alpha": "", "zeta": ""})
	e.startWatcher()
	e.openWith("sessions", `,"level":2`)
	e.openWith("alpha", "")
	e.openWith("zeta", `,"level":9`)
	e.must(e.a.Close(ctxT(t), "all"))
	if got := vaultOrder(journalEntries(t, e)); got != "zeta,sessions,alpha" {
		t.Fatalf("vault order %q", got)
	}
	if e.p.r.count("lock") != 1 {
		t.Fatal("screen not locked once")
	}
}

func TestBrokenSettingsCloseFirst(t *testing.T) {
	e := levelEnv(t, map[string]string{"sessions": "", "broken": ""})
	e.startWatcher()
	e.openWith("sessions", `,"level":9`)
	e.openWith("broken", `,"level":"x"`)
	err := e.a.Close(ctxT(t), "sessions")
	if err == nil || !strings.Contains(err.Error(), "broken: settings") {
		t.Fatalf("error %v", err)
	}
	if e.state("broken") != vault.StateClosed {
		t.Fatal("place with unreadable settings not closed by the cascade")
	}
}
