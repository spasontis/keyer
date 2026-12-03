package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/fido"
)

func TestPINHint(t *testing.T) {
	uv := &fido.Error{Err: fido.ErrUVRequired, Code: "FIDO_ERR_UV_INVALID"}
	err := pinHint(fmt.Errorf("probe: %w", uv), false, "keyer key add yk1")
	if err == nil || !strings.HasSuffix(err.Error(), "retry with the PIN: keyer key add yk1 --pin") || !errors.Is(err, fido.ErrUVRequired) {
		t.Fatalf("fingerprint miss: %v", err)
	}
	if err := pinHint(fido.ErrUVBlocked, false, "keyer open work"); err == nil || !strings.Contains(err.Error(), "keyer open work --pin") {
		t.Fatalf("fingerprint blocked: %v", err)
	}
	if err := pinHint(uv, true, "keyer open work"); strings.Contains(err.Error(), "--pin") {
		t.Fatalf("PIN already asked: %v", err)
	}
	if err := pinHint(fido.ErrTimeout, false, "keyer open work"); strings.Contains(err.Error(), "--pin") {
		t.Fatalf("timeout: %v", err)
	}
	if pinHint(nil, false, "x") != nil {
		t.Fatal("nil error changed")
	}
}

func TestFingerprintRetry(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	e.must(e.a.KeyAdd(ctx, "key-1", false))
	// Two misses: the third request goes through.
	e.p.auth.uvMisses = 2
	e.must(e.a.Init(ctx, "a", "key-1"))
	// Three misses: refused with the PIN line, no fourth request.
	e.p.auth.uvMisses = 3
	calls := e.p.auth.calls
	err := e.a.Init(ctx, "b", "key-1")
	if err == nil || !strings.Contains(err.Error(), "keyer init b --pin") {
		t.Fatalf("three misses: %v", err)
	}
	if n := e.p.auth.calls - calls; n != 3 {
		t.Fatalf("three misses: %d requests, expected 3", n)
	}
	e.p.auth.uvMisses = 0
}

func TestTouchTimeoutRetry(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	e.must(e.a.KeyAdd(ctx, "key-1", false))
	// Two timeouts: the third request goes through.
	e.p.auth.timeouts = 2
	e.must(e.a.Init(ctx, "a", "key-1"))
	// Three timeouts: refused as a timeout, no fourth request, no PIN line.
	e.p.auth.timeouts = 3
	calls := e.p.auth.calls
	err := e.a.Init(ctx, "b", "key-1")
	if !errors.Is(err, fido.ErrTimeout) || strings.Contains(err.Error(), "--pin") {
		t.Fatalf("three timeouts: %v", err)
	}
	if n := e.p.auth.calls - calls; n != 3 {
		t.Fatalf("three timeouts: %d requests, expected 3", n)
	}
	// A timeout and a miss share the three requests.
	e.p.auth.timeouts, e.p.auth.uvMisses = 1, 1
	e.must(e.a.Init(ctx, "c", "key-1"))
	e.p.auth.timeouts, e.p.auth.uvMisses = 0, 0
}

func TestKeyAddCreateRetry(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	miss := &fido.Error{Code: "FIDO_ERR_UV_INVALID", Err: fido.ErrUVRequired}
	timeout := &fido.Error{Code: "FIDO_ERR_ACTION_TIMEOUT", Err: fido.ErrTimeout}
	// A miss and a timeout: the third creation request goes through.
	e.p.auth.makeFails = []error{miss, timeout}
	e.must(e.a.KeyAdd(ctx, "key-1", false))
	if e.p.auth.makes != 3 || len(e.p.auth.rks["dev1"]) != 1 {
		t.Fatalf("miss and timeout: %d requests, %d credentials", e.p.auth.makes, len(e.p.auth.rks["dev1"]))
	}
	// Three misses on another key: refused, no fourth request, nothing saved.
	e.p.auth.insert("dev2")
	e.p.auth.makes = 0
	e.p.auth.makeFails = []error{miss, miss, miss}
	if err := e.a.KeyAdd(ctx, "key-2", false); !fido.FingerprintMiss(err) {
		t.Fatalf("three misses: %v", err)
	}
	if e.p.auth.makes != 3 {
		t.Fatalf("three misses: %d requests, expected 3", e.p.auth.makes)
	}
}

func TestRetryTouchStopsOnCancel(t *testing.T) {
	a := &App{Err: io.Discard, TouchTimeout: time.Second, TouchPause: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan error, 1)
	go func() {
		done <- a.retryTouch(ctx, false, func(context.Context) error {
			n++
			return &fido.Error{Code: "FIDO_ERR_UV_INVALID", Err: fido.ErrUVRequired}
		})
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !fido.FingerprintMiss(err) || n != 1 {
			t.Fatalf("cancel in pause: %v after %d requests", err, n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pause not ended by cancel")
	}
	// A PIN request is never repeated.
	n = 0
	err := a.retryTouch(context.Background(), true, func(context.Context) error {
		n++
		return fido.ErrTimeout
	})
	if !errors.Is(err, fido.ErrTimeout) || n != 1 {
		t.Fatalf("pin: %v after %d requests", err, n)
	}
}
