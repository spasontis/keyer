package config

import "testing"

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLinuxLayoutXDG(t *testing.T) {
	l, err := LinuxLayout(envOf(map[string]string{
		"XDG_DATA_HOME":   "/data/x/",
		"XDG_STATE_HOME":  "/state/x",
		"XDG_CONFIG_HOME": "/conf/x",
		"XDG_RUNTIME_DIR": "/run/user/4242",
	}), "/home/example")
	if err != nil {
		t.Fatal(err)
	}
	want := Layout{Data: "/data/x/keyer", State: "/state/x/keyer", Config: "/conf/x/keyer", Run: "/run/user/4242/keyer"}
	if l != want {
		t.Fatalf("%+v, want %+v", l, want)
	}
	if l.Journal() != "/state/x/keyer/journal.log" || l.Socket() != "/run/user/4242/keyer/watch.sock" {
		t.Fatalf("journal %s, socket %s", l.Journal(), l.Socket())
	}
}

func TestLinuxLayoutDefaults(t *testing.T) {
	// Relative XDG values are rejected per the specification.
	l, err := LinuxLayout(envOf(map[string]string{"XDG_DATA_HOME": "rel/data", "XDG_RUNTIME_DIR": "run"}), "/home/example")
	if err != nil {
		t.Fatal(err)
	}
	want := Layout{
		Data:   "/home/example/.local/share/keyer",
		State:  "/home/example/.local/state/keyer",
		Config: "/home/example/.config/keyer",
		Run:    "/home/example/.local/state/keyer/run",
	}
	if l != want {
		t.Fatalf("%+v, want %+v", l, want)
	}
}

func TestLinuxLayoutBadHome(t *testing.T) {
	if _, err := LinuxLayout(envOf(nil), "home/rel"); err == nil {
		t.Fatal("relative home directory accepted")
	}
}

func TestDefaultLayoutEnv(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_STATE_HOME", d+"/st")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", d+"/rt")
	l, err := DefaultLayout()
	if err != nil {
		t.Fatal(err)
	}
	if l.Data != d+"/.local/share/keyer" || l.State != d+"/st/keyer" || l.Run != d+"/rt/keyer" {
		t.Fatalf("%+v", l)
	}
}
