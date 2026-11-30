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
