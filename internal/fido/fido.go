// Package fido gets the hmac-secret output and creates a credential on a
// FIDO2 key. The core knows only the Authenticator interface; backends are
// the libfido2 tools (cli.go, Linux and macOS) and webauthn.dll (Windows).
package fido

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/secret"
)

// deviceList returns ids, or config.DefaultUSBIDs when ids is empty: a
// backend built without a list never accepts any device.
func deviceList(ids []config.USBID) []config.USBID {
	if len(ids) == 0 {
		return append([]config.USBID(nil), config.DefaultUSBIDs...)
	}
	return append([]config.USBID(nil), ids...)
}

// listed reports whether vid:pid is in ids; empty ids means any device.
func listed(ids []config.USBID, vid, pid uint16) bool {
	if len(ids) == 0 {
		return true
	}
	for _, id := range ids {
		if id.VID == vid && id.PID == pid {
			return true
		}
	}
	return false
}

// Device is a detected FIDO device. Path is the path for the libfido2 tool
// (/dev/hidrawN, ioreg://N) or empty when the backend selects the device itself.
type Device struct {
	Path    string
	VID     uint16
	PID     uint16
	Product string
}

// AssertRequest is an hmac-secret output request. Always up=true and uv=true:
// the output depends on UV.
type AssertRequest struct {
	RPID   string
	CredID []byte
	// Salt is already in PRF form (PRFSalt). Not a secret, but not printed either.
	Salt [32]byte
	// PIN is the fallback path: the PIN is requested by the libfido2 tool
	// in the terminal or by a system dialog. Keyer never sees the PIN.
	PIN bool
}

// CredentialRequest creates a non-resident hmac-secret credential with
// credProtect=uv-required.
type CredentialRequest struct {
	RPID     string
	UserName string
	UserID   []byte
	PIN      bool
}

// Credential is a created credential. The ID is not a secret.
type Credential struct {
	ID     []byte
	Device Device
}

// Authenticator is the link to the key.
type Authenticator interface {
	// Name returns the backend name for check and the journal.
	Name() string
	// Devices lists inserted FIDO devices without requesting a touch.
	Devices(ctx context.Context) ([]Device, error)
	// HMACSecret requests the hmac-secret output (32 bytes) on touch.
	// A key without this credential returns ErrNoCredentials.
	HMACSecret(ctx context.Context, req AssertRequest) (*secret.Buffer, error)
	// MakeCredential creates a credential on touch.
	MakeCredential(ctx context.Context, req CredentialRequest) (Credential, error)
}

// Key errors. Compare with errors.Is.
var (
	ErrNotImplemented = errors.New("not implemented on this OS")
	ErrNoDevice       = errors.New("no key inserted")
	ErrNoCredentials  = errors.New("credential not found on the key")
	ErrUPRequired     = errors.New("key touch required")
	ErrUVRequired     = errors.New("user verification required: fingerprint or PIN")
	ErrPINInvalid     = errors.New("invalid PIN")
	ErrPINBlocked     = errors.New("PIN blocked")
	ErrPINRequired    = errors.New("PIN required")
	ErrUVBlocked      = errors.New("fingerprint blocked: open with --pin or --phrase")
	ErrTimeout        = errors.New("touch timed out")
	ErrDenied         = errors.New("request denied on the key")
	ErrUnsupported    = errors.New("key does not support hmac-secret")
	ErrProtocol       = errors.New("tool response not parsed")
)

// Error is a libfido2 error with its original code.
type Error struct {
	Code string // FIDO_ERR_*
	Err  error
}

func (e *Error) Error() string { return fmt.Sprintf("%v (%s)", e.Err, e.Code) }
func (e *Error) Unwrap() error { return e.Err }

var codes = map[string]error{
	"FIDO_ERR_NO_CREDENTIALS":        ErrNoCredentials,
	"FIDO_ERR_UP_REQUIRED":           ErrUPRequired,
	"FIDO_ERR_UNSUPPORTED_OPTION":    ErrUVRequired,
	"FIDO_ERR_PIN_INVALID":           ErrPINInvalid,
	"FIDO_ERR_PIN_AUTH_INVALID":      ErrPINInvalid,
	"FIDO_ERR_PIN_BLOCKED":           ErrPINBlocked,
	"FIDO_ERR_PIN_AUTH_BLOCKED":      ErrPINBlocked,
	"FIDO_ERR_PIN_REQUIRED":          ErrPINRequired,
	"FIDO_ERR_PIN_NOT_SET":           ErrPINRequired,
	"FIDO_ERR_UV_BLOCKED":            ErrUVBlocked,
	"FIDO_ERR_UV_INVALID":            ErrUVRequired,
	"FIDO_ERR_ACTION_TIMEOUT":        ErrTimeout,
	"FIDO_ERR_USER_ACTION_TIMEOUT":   ErrTimeout,
	"FIDO_ERR_OPERATION_DENIED":      ErrDenied,
	"FIDO_ERR_KEEPALIVE_CANCEL":      ErrDenied,
	"FIDO_ERR_UNSUPPORTED_EXTENSION": ErrUnsupported,
	"FIDO_ERR_RX":                    ErrNoDevice,
	"FIDO_ERR_TX":                    ErrNoDevice,
}

var codeRe = regexp.MustCompile(`FIDO_ERR_[A-Z0-9_]+`)

// ParseError maps libfido2 tool error output to a package error.
// Without a code it returns ErrProtocol with the first output line.
func ParseError(stderr []byte) error {
	s := string(stderr)
	if m := codeRe.FindString(s); m != "" {
		if e, ok := codes[m]; ok {
			return &Error{Code: m, Err: e}
		}
		return &Error{Code: m, Err: ErrProtocol}
	}
	line := strings.TrimSpace(s)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	if len(line) > 200 {
		line = line[:200]
	}
	return fmt.Errorf("%w: %s", ErrProtocol, line)
}

// Fallback reports whether to try the next slot or device.
func Fallback(err error) bool {
	return errors.Is(err, ErrNoCredentials) || errors.Is(err, ErrNoDevice)
}

// Unimplemented is an Authenticator stub for OSes without a backend.
type Unimplemented struct{}

func (Unimplemented) Name() string { return "none" }
func (Unimplemented) Devices(context.Context) ([]Device, error) {
	return nil, ErrNotImplemented
}
func (Unimplemented) HMACSecret(context.Context, AssertRequest) (*secret.Buffer, error) {
	return nil, ErrNotImplemented
}
func (Unimplemented) MakeCredential(context.Context, CredentialRequest) (Credential, error) {
	return Credential{}, ErrNotImplemented
}
