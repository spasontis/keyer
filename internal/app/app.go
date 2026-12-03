// Package app implements the Keyer commands on top of the platform interfaces.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/ipc"
	"github.com/spasontis/keyer/internal/journal"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/platform"
	"github.com/spasontis/keyer/internal/secret"
	"github.com/spasontis/keyer/internal/vault"
)

// App runs the commands. The I/O fields are replaced in tests.
type App struct {
	P   platform.Platform
	In  io.Reader
	Out io.Writer
	Err io.Writer

	// OpenJournal opens the journal; nil means the platform journal file.
	OpenJournal func(path string) (journal.Writer, error)
	// TouchTimeout is the touch wait (60 s).
	TouchTimeout time.Duration
	// TouchPause is the pause before a repeated touch request (1.5 s).
	TouchPause time.Duration
	// sshName is the program keyer ssh looks up in PATH; "" means ssh.
	sshName string
	// VaultTimeout is the vault open and create deadline (60 s).
	VaultTimeout time.Duration
	// Terminal reports whether a stream is a terminal; nil means term.IsTerminal.
	Terminal func(f any) bool
	// Start starts a client argv for keyer run; nil means os/exec, detached.
	Start func(argv []string) error
	// RunGPG runs gpg with stdin and returns its stdout; nil means os/exec.
	RunGPG func(ctx context.Context, argv []string, stdin []byte) ([]byte, error)
	// Getenv reads the environment; nil means os.Getenv.
	Getenv func(string) string

	// asking is the touch request shown by the panel while the key waits.
	asking *touchAsk
}

// New returns the commands on this OS platform with the process I/O.
func New(p platform.Platform) *App {
	return &App{P: p, In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
}

func (a *App) touchTimeout() time.Duration {
	if a.TouchTimeout > 0 {
		return a.TouchTimeout
	}
	return 60 * time.Second
}

func (a *App) vaultTimeout() time.Duration {
	if a.VaultTimeout > 0 {
		return a.VaultTimeout
	}
	return 60 * time.Second
}

func (a *App) say(format string, args ...any) {
	fmt.Fprintf(a.Err, format+"\n", args...)
}

func (a *App) isTerminal(f any) bool {
	if a.Terminal != nil {
		return a.Terminal(f)
	}
	if fd, ok := f.(interface{ Fd() uintptr }); ok {
		return term.IsTerminal(int(fd.Fd()))
	}
	return false
}

func (a *App) layout() (config.Layout, error) {
	l, err := a.P.Layout()
	if err != nil {
		return l, err
	}
	return l, l.Validate()
}

// authenticator returns the key backend limited to the device list of keys.
func (a *App) authenticator(keys *config.KeyList) (fido.Authenticator, error) {
	ids, err := keys.IDs()
	if err != nil {
		return nil, err
	}
	return a.P.Authenticator(ids)
}

// listedAuthenticator reads keys.json and returns the key backend limited
// to its device list.
func (a *App) listedAuthenticator() (fido.Authenticator, error) {
	l, err := a.layout()
	if err != nil {
		return nil, err
	}
	keys, err := config.LoadKeyList(l.Keys())
	if err != nil {
		return nil, err
	}
	return a.authenticator(keys)
}

func (a *App) journal(l config.Layout) (journal.Writer, func(), error) {
	if a.OpenJournal != nil {
		j, err := a.OpenJournal(l.Journal())
		return j, func() {}, err
	}
	j, err := journal.Open(l.Journal())
	if err != nil {
		return nil, nil, fmt.Errorf("journal: %w", err)
	}
	return j, func() { j.Close() }, nil
}

// place is a place on disk.
type place struct {
	spec vault.Spec
	v    vault.Vault
}

func (a *App) place(l config.Layout, name, backend string) (*place, error) {
	root, err := l.PlaceRoot(name)
	if err != nil {
		return nil, err
	}
	spec := vault.Spec{Place: name, Root: root, Backend: backend}
	v, err := a.P.Vault(spec)
	if err != nil {
		return &place{spec: spec, v: vault.Unimplemented{Spec: spec}}, err
	}
	return &place{spec: spec, v: v}, nil
}

// placeWithHeader returns a place with its parsed header.
func (a *App) placeWithHeader(l config.Layout, name string) (*place, *keyslot.Header, error) {
	root, err := l.PlaceRoot(name)
	if err != nil {
		return nil, nil, err
	}
	h, err := keyslot.ReadHeader(vault.Spec{Root: root}.HeaderPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("place %q does not exist: keyer init %s", name, name)
		}
		return nil, nil, err
	}
	// On a platform error the place is returned with a vault stub: close
	// still tries to close it.
	p, err := a.place(l, name, h.Backend)
	return p, h, err
}

func (a *App) watcher(l config.Layout) (*ipc.Client, error) {
	g, err := a.P.IPC()
	if err != nil {
		return nil, err
	}
	return &ipc.Client{Path: l.Socket(), Guard: g}, nil
}

// readSecret reads a secret: from the terminal without echo or as a line
// from a pipe. Arguments, environment variables and the clipboard are not
// used. Input is read one byte at a time directly into a locked buffer of
// fixed capacity: neither a read buffer nor slice growth leaves copies of the
// secret on the heap. In a terminal the line is held until Enter by the OS
// terminal driver, not by the process.
func (a *App) readSecret(prompt string, max int) (*secret.Buffer, error) {
	if f, ok := a.In.(*os.File); ok && a.isTerminal(f) {
		fmt.Fprint(a.Err, prompt)
		restore, err := noEcho(f.Fd())
		if err != nil {
			return nil, fmt.Errorf("terminal echo not disabled: %w", err)
		}
		b, rerr := readLine(ttyReader(f), max)
		fmt.Fprintln(a.Err)
		if err := restore(); err != nil && rerr == nil {
			b.Destroy()
			return nil, fmt.Errorf("terminal mode not restored: %w", err)
		}
		return b, rerr
	}
	return readLine(a.In, max)
}

// readLine reads a line up to a newline or EOF, at most max bytes; a '\r'
// before the newline is dropped.
func readLine(r io.Reader, max int) (*secret.Buffer, error) {
	buf, err := secret.NewLocked(max + 1)
	if err != nil {
		return nil, err
	}
	var one [1]byte
	n := 0
	for {
		_, err = io.ReadFull(r, one[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			secret.Wipe(one[:])
			buf.Destroy()
			return nil, err
		}
		if one[0] == '\n' {
			break
		}
		if n == max {
			secret.Wipe(one[:])
			buf.Destroy()
			return nil, errors.New("input too long")
		}
		buf.Bytes()[n] = one[0]
		n++
	}
	secret.Wipe(one[:])
	if n > 0 && buf.Bytes()[n-1] == '\r' {
		n--
	}
	out := secret.New(n)
	copy(out.Bytes(), buf.Bytes()[:n])
	buf.Destroy()
	return out, nil
}

func credTag(id []byte) string { return config.CredTag(id) }
