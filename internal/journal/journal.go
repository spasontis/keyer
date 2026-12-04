// Package journal keeps the journal: JSON lines outside the vault, mode 0600,
// append with fsync, SHA-256 hash chain. Secrets, salts, hmac-secret output and
// paths inside the vault are not recorded. The chain reveals retroactive edits
// but does not prevent them.
package journal

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// Journal events.
const (
	OpenRequest  = "open-request"
	OpenOK       = "open-ok"
	OpenFail     = "open-fail"
	CloseStart   = "close-start"
	CloseStep    = "close-step"
	CloseDone    = "close-done"
	CloseCascade = "close-cascade"
	CloseTimer   = "close-timer"
	IdleMissing  = "idle-unavailable"
	KeyRemoved   = "key-removed"
	WatchStart   = "watch-start"
	WatchStop    = "watch-stop"
	Watchdog     = "watchdog"
	CheckRequest = "check-request"
	CheckResult  = "check-result"
	SlotChange   = "slot-change"
	KeyAdd       = "key-add"
	Init         = "init"
	GPGRequest   = "gpg-request"
	GPGOpen      = "gpg-open"
	GPGClose     = "gpg-close"
	// TouchAsk is a touch request shown by the panel: a new one or a change
	// of its state (pending, queued, miss, ok, failed, timeout, pin, expired).
	TouchAsk = "touch-ask"
)

// Results.
const (
	ResultOK    = "ok"
	ResultError = "error"
)

// Entry — a journal line.
type Entry struct {
	Time   string `json:"time"`
	Event  string `json:"event"`
	Place  string `json:"place,omitempty"`
	Slot   string `json:"slot,omitempty"`
	Cred   string `json:"cred,omitempty"`
	Step   string `json:"step,omitempty"`
	PID    int    `json:"pid"`
	Result string `json:"result,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Ask, Subject, Source and State describe a touch request (TouchAsk).
	Ask     uint64 `json:"ask,omitempty"`
	Subject string `json:"subject,omitempty"`
	Source  string `json:"source,omitempty"`
	State   string `json:"state,omitempty"`
	Prev    string `json:"prev"`
}

// Writer — journal writer. A write error means the action is refused.
type Writer interface {
	Write(e Entry) error
}

// Journal — an open journal file. Several processes write to the journal
// (the watcher and commands), so each write takes the lock file and reads
// the hash of the last line from disk, not from memory.
type Journal struct {
	mu   sync.Mutex
	f    *os.File
	path string
	now  func() time.Time
}

// Lock file timeouts.
const (
	lockWait  = 3 * time.Second
	lockStale = 10 * time.Second
)

const maxLine = 64 << 10

// genesis — prev of the first line.
var genesis = hex.EncodeToString(make([]byte, sha256.Size))

// Open opens the journal for appending, creates the directory 0700 and the file 0600,
// verifies the chain and continues it.
func Open(path string) (*Journal, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("journal path is not absolute: %q", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("journal is not a regular file")
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	j := &Journal{f: f, path: path, now: time.Now}
	// Verified under the lock: a concurrent write cannot truncate a line.
	unlock, err := j.lock()
	if err != nil {
		f.Close()
		return nil, err
	}
	_, err = verify(f)
	unlock()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("journal %s: %w", path, err)
	}
	return j, nil
}

// lock — lock file next to the journal. A lock older than lockStale is treated
// as left by a crashed process and removed.
func (j *Journal) lock() (func(), error) {
	lp := j.path + ".lock"
	deadline := time.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(lp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(lp) }, nil
		}
		// On Windows a lock file in delete-pending state (removed by another
		// writer, handle not yet closed) fails create with ERROR_ACCESS_DENIED:
		// treated as busy until the deadline.
		pending := runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission)
		if !errors.Is(err, os.ErrExist) && !pending {
			return nil, err
		}
		if pending {
			if time.Now().After(deadline) {
				return nil, err
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if fi, serr := os.Stat(lp); serr == nil && time.Since(fi.ModTime()) > lockStale {
			os.Remove(lp)
			continue
		}
		if time.Now().After(deadline) {
			return nil, errors.New("journal lock busy")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// lastHash — hash of the last line of the file, or genesis for an empty file.
func lastHash(f *os.File) (string, error) {
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := fi.Size()
	if size == 0 {
		return genesis, nil
	}
	n := int64(maxLine + 1)
	if n > size {
		n = size
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, size-n); err != nil && err != io.EOF {
		return "", err
	}
	if buf[len(buf)-1] != '\n' {
		return "", fmt.Errorf("%w: last line truncated", ErrChain)
	}
	body := buf[:len(buf)-1]
	i := bytes.LastIndexByte(body, '\n')
	if i < 0 && n < size {
		return "", fmt.Errorf("%w: line longer than %d bytes", ErrChain, maxLine)
	}
	return lineHash(body[i+1:]), nil
}

// SetClock replaces the clock (tests).
func (j *Journal) SetClock(now func() time.Time) { j.now = now }

// Write appends a line and flushes it to disk before returning.
func (j *Journal) Write(e Entry) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return errors.New("journal closed")
	}
	unlock, err := j.lock()
	if err != nil {
		return err
	}
	defer unlock()
	prev, err := lastHash(j.f)
	if err != nil {
		return err
	}
	e.Time = j.now().Format(time.RFC3339Nano)
	if e.PID == 0 {
		e.PID = os.Getpid()
	}
	e.Prev = prev
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := j.f.Write(line); err != nil {
		return err
	}
	return j.f.Sync()
}

// Close closes the file.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return nil
	}
	err := j.f.Close()
	j.f = nil
	return err
}

func lineHash(line []byte) string {
	h := sha256.Sum256(line)
	return hex.EncodeToString(h[:])
}

// ErrChain — the hash chain is broken: a line was edited, inserted or removed.
var ErrChain = errors.New("journal chain broken")

// Verify verifies the chain and returns the hash of the last line.
func Verify(r io.Reader) (string, error) { return verify(r) }

func verify(r io.Reader) (string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLine)
	prev := genesis
	n := 0
	for sc.Scan() {
		n++
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			return "", fmt.Errorf("%w: empty line %d", ErrChain, n)
		}
		var e struct {
			Prev string `json:"prev"`
		}
		if err := json.Unmarshal(line, &e); err != nil {
			return "", fmt.Errorf("%w: line %d not parsed", ErrChain, n)
		}
		if e.Prev != prev {
			return "", fmt.Errorf("%w: line %d", ErrChain, n)
		}
		prev = lineHash(line)
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return prev, nil
}

// Discard — a test journal that accepts everything.
type Discard struct{}

func (Discard) Write(Entry) error { return nil }

// Memory — an in-memory test journal; Err makes writes fail.
type Memory struct {
	mu      sync.Mutex
	Entries []Entry
	Err     error
}

func (m *Memory) Write(e Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return m.Err
	}
	m.Entries = append(m.Entries, e)
	return nil
}

// Events — events in order.
func (m *Memory) Events() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.Entries))
	for i, e := range m.Entries {
		out[i] = e.Event
	}
	return out
}
