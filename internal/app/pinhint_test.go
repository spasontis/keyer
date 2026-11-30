package app

import (
	"errors"
	"fmt"
	"strings"
	"testing"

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
