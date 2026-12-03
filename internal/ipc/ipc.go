// Package ipc connects keyer open, close and status to the watcher over
// a local socket. Only commands and state travel over it, no secrets.
// Directory and peer checks come from the platform (SO_PEERCRED,
// LOCAL_PEERCRED, directory owner on Windows); without them the connection
// is rejected.
package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Guard — platform checks.
type Guard interface {
	// CheckDir — the socket directory belongs to the user and is closed to others.
	CheckDir(dir string) error
	// CheckPeer — the peer runs as the same user.
	CheckPeer(c net.Conn) error
}

// ErrNotImplemented — checks for this OS are not wired in.
var ErrNotImplemented = errors.New("not implemented on this OS")

// Operations.
const (
	OpPing     = "ping"
	OpStatus   = "status"
	OpRegister = "register"
	// OpAsk registers a touch request for the request panel; the response
	// carries its ID and the number of panels that show it.
	OpAsk = "ask"
	// OpAskState updates a registered request (Ask.ID, Ask.State).
	OpAskState = "ask-state"
	// OpFollow streams requests: the pending ones first, then every change,
	// one Response with Ask per line, until the client disconnects.
	OpFollow = "follow"
)

// Ask states.
const (
	AskPending = "pending" // waiting for a touch
	AskQueued  = "queued"  // waiting for another key request to end; no touch yet
	AskMiss    = "miss"    // fingerprint not recognized, the key waits again
	AskOK      = "ok"      // touch accepted
	AskFailed  = "failed"  // the key refused or the command failed
	AskTimeout = "timeout" // no touch in time
	AskPIN     = "pin"     // the fingerprint is blocked or a PIN is asked: terminal only
	AskExpired = "expired" // the requester went away without a result
)

// Ask is a touch request shown by the request panel. It carries names only:
// a place, an SSH host, a directory; no secrets.
type Ask struct {
	ID uint64 `json:"id,omitempty"`
	// Subject is what the touch opens: a place, an SSH host.
	Subject string `json:"subject,omitempty"`
	// Source is who asks: "agent", "terminal" or "process", with the
	// directory name.
	Source string `json:"source,omitempty"`
	State  string `json:"state,omitempty"`
	// Left is the fingerprint attempts left on the key after a miss; 0 is
	// unknown.
	Left int `json:"left,omitempty"`
}

// Request — a request to the watcher.
type Request struct {
	Op    string `json:"op"`
	Place string `json:"place,omitempty"`
	// Root — place root in the layout of the open command (OpRegister). The watcher
	// compares it with its own layout: different XDG_* in the service and the session
	// would give a place the watcher cannot see and would not close.
	Root string `json:"root,omitempty"`
	// VaultID — header vault_id in hex (OpRegister).
	VaultID string `json:"vault_id,omitempty"`
	// MaxOpen and IdleClose — the place timers from its settings, minutes,
	// 0 is off (OpRegister).
	MaxOpen   int `json:"max_open,omitempty"`
	IdleClose int `json:"idle_close,omitempty"`
	// Fresh — the vault was mounted by this open, the open time restarts
	// (OpRegister).
	Fresh bool `json:"fresh,omitempty"`
	// Ask is the request of OpAsk and OpAskState.
	Ask *Ask `json:"ask,omitempty"`
}

// Response — a watcher response.
type Response struct {
	OK         bool     `json:"ok"`
	Error      string   `json:"error,omitempty"`
	Healthy    bool     `json:"healthy"`
	KeyPresent bool     `json:"key_present"`
	Registered []string `json:"registered,omitempty"`
	// CloseFailed — the last close was not confirmed, retrying.
	CloseFailed bool `json:"close_failed,omitempty"`
	// Ask is the registered request (OpAsk) or a streamed change (OpFollow).
	Ask *Ask `json:"ask,omitempty"`
	// Followers is the number of connected panels (OpAsk): 0 means nobody
	// shows the request and the caller falls back to a notification.
	Followers int `json:"followers,omitempty"`
}

// Handler handles a request.
type Handler interface {
	Handle(ctx context.Context, req Request) Response
}

// HandlerFunc — a function as a Handler.
type HandlerFunc func(ctx context.Context, req Request) Response

func (f HandlerFunc) Handle(ctx context.Context, req Request) Response { return f(ctx, req) }

const (
	maxMsg  = 4096
	timeout = 5 * time.Second
)

// Server — the watcher server.
type Server struct {
	Path    string
	Guard   Guard
	Handler Handler
	// Follow serves OpFollow: it sends changes until ctx ends (the client
	// disconnected or the server stops) or send fails. nil refuses OpFollow.
	Follow func(ctx context.Context, send func(Response) error)

	mu sync.Mutex
	ln net.Listener
}

// Listen checks the directory, removes a socket left by a previous run and
// listens.
func (s *Server) Listen() error {
	if s.Guard == nil {
		return fmt.Errorf("socket check: %w", ErrNotImplemented)
	}
	if !filepath.IsAbs(s.Path) {
		return fmt.Errorf("socket path is not absolute: %q", s.Path)
	}
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := s.Guard.CheckDir(dir); err != nil {
		return fmt.Errorf("socket directory: %w", err)
	}
	if fi, err := os.Lstat(s.Path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || fi.Mode().IsDir() {
			return fmt.Errorf("socket path is a link or directory: %s", s.Path)
		}
		c, derr := net.DialTimeout("unix", s.Path, time.Second)
		if derr == nil {
			c.Close()
			return errors.New("watcher already running")
		}
		if err := os.Remove(s.Path); err != nil {
			return err
		}
	}
	ln, err := net.Listen("unix", s.Path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	return nil
}

// Serve accepts connections until ctx is canceled.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln == nil {
		return errors.New("Listen not called")
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.serveConn(ctx, c)
	}
}

// Close closes the socket and removes the file.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	err := s.ln.Close()
	s.ln = nil
	_ = os.Remove(s.Path)
	return err
}

func (s *Server) serveConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := s.Guard.CheckPeer(c); err != nil {
		_ = writeMsg(c, Response{Error: "peer rejected"})
		return
	}
	var req Request
	if err := readMsg(c, &req); err != nil {
		_ = writeMsg(c, Response{Error: "request not parsed"})
		return
	}
	if req.Op == OpFollow {
		s.follow(ctx, c)
		return
	}
	_ = writeMsg(c, s.Handler.Handle(ctx, req))
}

// follow streams changes without a deadline. The client sends nothing
// after the request: a read that returns means it disconnected.
func (s *Server) follow(ctx context.Context, c net.Conn) {
	if s.Follow == nil {
		_ = writeMsg(c, Response{Error: "follow not supported"})
		return
	}
	_ = c.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		var b [1]byte
		_, _ = c.Read(b[:])
		cancel()
	}()
	s.Follow(ctx, func(r Response) error {
		_ = c.SetWriteDeadline(time.Now().Add(timeout))
		return writeMsg(c, r)
	})
}

func writeMsg(c net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) >= maxMsg {
		return errors.New("message too long")
	}
	_, err = c.Write(append(b, '\n'))
	return err
}

func readMsg(c net.Conn, v any) error {
	r := bufio.NewReaderSize(&limited{c: c, n: maxMsg}, maxMsg)
	line, err := r.ReadSlice('\n')
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

type limited struct {
	c net.Conn
	n int
}

func (l *limited) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("message too long")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	n, err := l.c.Read(p)
	l.n -= n
	return n, err
}

// Client — the watcher client.
type Client struct {
	Path  string
	Guard Guard
}

// ErrNoWatcher — the watcher does not respond.
var ErrNoWatcher = errors.New("watcher not responding: keyer watch is not running")

// dial checks the socket directory, connects and checks the peer.
func (cl *Client) dial(ctx context.Context) (net.Conn, error) {
	if cl.Guard == nil {
		return nil, fmt.Errorf("socket check: %w", ErrNotImplemented)
	}
	dir := filepath.Dir(cl.Path)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		// keyer watch creates the directory: if it is missing, the watcher never ran.
		return nil, fmt.Errorf("%w (no directory %s)", ErrNoWatcher, dir)
	}
	if err := cl.Guard.CheckDir(dir); err != nil {
		return nil, fmt.Errorf("socket directory: %w", err)
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "unix", cl.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoWatcher, err)
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := cl.Guard.CheckPeer(c); err != nil {
		c.Close()
		return nil, fmt.Errorf("peer: %w", err)
	}
	return c, nil
}

// Follow sends OpFollow and calls f for every streamed response until ctx
// ends, the watcher closes the stream or f returns an error.
func (cl *Client) Follow(ctx context.Context, f func(Response) error) error {
	c, err := cl.dial(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := writeMsg(c, Request{Op: OpFollow}); err != nil {
		return err
	}
	_ = c.SetDeadline(time.Time{})
	r := bufio.NewReaderSize(c, maxMsg)
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				return errors.New("message too long")
			}
			return fmt.Errorf("%w: %v", ErrNoWatcher, err)
		}
		var resp Response
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&resp); err != nil {
			return err
		}
		if !resp.OK {
			if resp.Error == "" {
				resp.Error = "refused"
			}
			return errors.New(resp.Error)
		}
		if err := f(resp); err != nil {
			return err
		}
	}
}

// Call sends a request. A response with an error is returned as an error.
func (cl *Client) Call(ctx context.Context, req Request) (Response, error) {
	if cl.Guard == nil {
		return Response{}, fmt.Errorf("socket check: %w", ErrNotImplemented)
	}
	dir := filepath.Dir(cl.Path)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		// keyer watch creates the directory: if it is missing, the watcher never ran.
		return Response{}, fmt.Errorf("%w (no directory %s)", ErrNoWatcher, dir)
	}
	if err := cl.Guard.CheckDir(dir); err != nil {
		return Response{}, fmt.Errorf("socket directory: %w", err)
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "unix", cl.Path)
	if err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrNoWatcher, err)
	}
	defer c.Close()
	dl := time.Now().Add(timeout)
	if t, ok := ctx.Deadline(); ok && t.Before(dl) {
		dl = t
	}
	_ = c.SetDeadline(dl)
	if err := cl.Guard.CheckPeer(c); err != nil {
		return Response{}, fmt.Errorf("peer: %w", err)
	}
	if err := writeMsg(c, req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := readMsg(c, &resp); err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrNoWatcher, err)
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "refused"
		}
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}
