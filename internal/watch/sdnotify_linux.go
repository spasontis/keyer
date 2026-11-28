package watch

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
)

// SDNotify sends systemd service notifications over NOTIFY_SOCKET: READY=1
// after start and WATCHDOG=1 from the main loop. systemd kills the process
// after WatchdogSec without a heartbeat and runs ExecStopPost (keyer close all).
type SDNotify struct {
	Socket string // path or @name of an abstract socket

	mu   sync.Mutex
	conn *net.UnixConn
}

// SDNotifyFromEnv returns a notifier for NOTIFY_SOCKET; without the variable
// it returns nil: no service, started from a terminal.
func SDNotifyFromEnv() (*SDNotify, error) {
	s := os.Getenv("NOTIFY_SOCKET")
	if s == "" {
		return nil, nil
	}
	if !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "@") {
		return nil, fmt.Errorf("NOTIFY_SOCKET %q: expected a path or @name", s)
	}
	return &SDNotify{Socket: s}, nil
}

func (n *SDNotify) send(msg string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.conn == nil {
		addr := n.Socket
		if strings.HasPrefix(addr, "@") {
			addr = "\x00" + addr[1:]
		}
		c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
		if err != nil {
			return fmt.Errorf("NOTIFY_SOCKET: %w", err)
		}
		n.conn = c
	}
	if _, err := n.conn.Write([]byte(msg)); err != nil {
		n.conn.Close()
		n.conn = nil
		return fmt.Errorf("NOTIFY_SOCKET: %w", err)
	}
	return nil
}

// Ready sends READY=1.
func (n *SDNotify) Ready() error {
	if n == nil {
		return errors.New("service not configured")
	}
	return n.send("READY=1")
}

// Ping sends WATCHDOG=1.
func (n *SDNotify) Ping() error {
	if n == nil {
		return errors.New("service not configured")
	}
	return n.send("WATCHDOG=1")
}

var _ Pinger = (*SDNotify)(nil)
