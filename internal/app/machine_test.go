package app

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/spasontis/keyer/internal/watch"
)

// controlDir makes a ControlPath directory with one listening socket.
func controlDir(t *testing.T) (dir, sock string) {
	t.Helper()
	d, err := os.MkdirTemp("", "kcm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	sock = filepath.Join(d, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return d, sock
}

func (e *env) writeMachine(body string) {
	e.t.Helper()
	e.must(os.MkdirAll(e.p.layout.Config, 0o700))
	e.must(os.WriteFile(e.p.layout.Machine(), []byte(body), 0o600))
}

// Guard: with no place open, key removal closed the screen and the agent
// but left ssh master connections usable for their whole ControlPersist.
func TestCloseAllClosesMachineSockets(t *testing.T) {
	e := newEnv(t)
	dir, sock := controlDir(t)
	e.writeMachine(`{"format":1,"ssh":{"control_dir":"` + dir + `"}}`)
	e.must(e.a.Close(ctxT(t), "all"))
	if e.p.r.count("run "+fk("ssh")+" -O exit -S "+sock+" x") != 1 {
		t.Fatalf("socket not closed: %v", e.p.r.log)
	}
}

func TestWatcherRemovalClosesMachineSockets(t *testing.T) {
	e := newEnv(t)
	dir, sock := controlDir(t)
	e.writeMachine(`{"format":1,"ssh":{"control_dir":"` + dir + `"}}`)
	w := e.startWatcher()
	eventually(t, "armed", func() bool { return w.Status().Armed() })
	before := e.p.r.count("run " + fk("ssh") + " -O exit -S " + sock + " x")
	e.p.pres.set(false)
	eventually(t, "sockets closed on removal", func() bool {
		return e.p.r.count("run "+fk("ssh")+" -O exit -S "+sock+" x") > before
	})
}

func TestBadMachineSettingsUnconfirmed(t *testing.T) {
	e := newEnv(t)
	e.writeMachine(`{"format":1,"ssh":{"control_dir":"relative"}}`)
	err := e.a.Close(ctxT(t), "all")
	if !errors.Is(err, watch.ErrUnconfirmed) {
		t.Fatalf("error %v", err)
	}
	if e.p.r.count("run "+fk("ssh-add")+" -D") != 1 || e.p.r.count("lock") != 1 {
		t.Fatal("bad machine.json stopped the rest of the close")
	}
}

func TestPlaceCloseKeepsMachineSockets(t *testing.T) {
	e := levelEnv(t, map[string]string{"sessions": ""})
	dir, sock := controlDir(t)
	e.writeMachine(`{"format":1,"ssh":{"control_dir":"` + dir + `"}}`)
	e.startWatcher()
	e.openWith("sessions", "")
	// The watcher start closes the sockets once; the place close must not.
	before := e.p.r.count("run " + fk("ssh") + " -O exit -S " + sock)
	e.must(e.a.Close(ctxT(t), "sessions"))
	if e.p.r.count("run "+fk("ssh")+" -O exit -S "+sock) != before {
		t.Fatal("place close closed the machine sockets")
	}
}
