package fido

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/secret"
)

// webauthn.dll backend: WebAuthNAuthenticatorGetAssertion with the
// hmac-secret extension. Structs mirror webauthn.h (Windows SDK); the layout
// is checked by a test on 64-bit targets.
//
// Salt. The core passes the salt already in PRF form: SHA-256("WebAuthn PRF" ‖ 0 ‖ input).
// So the call sets WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG (the salt
// goes to the key as is). Without the flag Windows computes the same PRF
// form from the input itself; the key output is the same in both cases and
// matches Linux, macOS and browsers.
//
// Credentials are not created here: webauthn.dll does not enable hmac-secret
// for a non-resident credential (libfido2, winhello.c). Create the resident
// credential on Linux or macOS; Discover then finds it on the key without
// the key list file.

const (
	waAPIMin = 4 // GET_ASSERTION_OPTIONS v6 and ASSERTION v3 since API version 4

	waGetAssertionOptionsV6 = 6
	waClientDataV1          = 1
	waCredentialV1          = 1
	waAssertionHMACVersion  = 3

	waAttachmentCrossPlatform = 2
	waUVRequired              = 1
	waFlagRawHMACSalt         = 0x00100000

	waDefaultTimeout = 60 * time.Second
)

type waCredential struct {
	Version uint32
	CbID    uint32
	PbID    *byte
	Type    *uint16
}

type waCredentials struct {
	Count uint32
	List  *waCredential
}

type waExtensions struct {
	Count uint32
	List  uintptr
}

type waClientData struct {
	Version uint32
	CbJSON  uint32
	PbJSON  *byte
	HashAlg *uint16
}

type waHMACSalt struct {
	CbFirst  uint32
	PbFirst  *byte
	CbSecond uint32
	PbSecond *byte
}

type waSaltValues struct {
	Global *waHMACSalt
	Count  uint32
	List   uintptr
}

type waGetAssertionOptions struct {
	Version     uint32
	TimeoutMs   uint32
	Credentials waCredentials
	Extensions  waExtensions
	Attachment  uint32
	UV          uint32
	Flags       uint32
	// v2
	U2FAppID     *uint16
	U2FAppIDUsed *int32
	// v3
	CancellationID *windows.GUID
	// v4
	AllowList uintptr
	// v5
	LargeBlobOp uint32
	CbLargeBlob uint32
	PbLargeBlob *byte
	// v6
	HMACSaltValues   *waSaltValues
	BrowserInPrivate int32
}

type waAssertion struct {
	Version     uint32
	CbAuthData  uint32
	PbAuthData  *byte
	CbSignature uint32
	PbSignature *byte
	Credential  waCredential
	CbUserID    uint32
	PbUserID    *byte
	// v2
	Extensions      waExtensions
	CbLargeBlob     uint32
	PbLargeBlob     *byte
	LargeBlobStatus uint32
	// v3
	HMACSecret *waHMACSalt
	// v4
	UsedTransport uint32
}

var (
	modWebAuthn        = windows.NewLazySystemDLL("webauthn.dll")
	procWAVersion      = modWebAuthn.NewProc("WebAuthNGetApiVersionNumber")
	procWAGetAssertion = modWebAuthn.NewProc("WebAuthNAuthenticatorGetAssertion")
	procWAFreeAssert   = modWebAuthn.NewProc("WebAuthNFreeAssertion")
	procWAErrorName    = modWebAuthn.NewProc("WebAuthNGetErrorName")
	procWACancelID     = modWebAuthn.NewProc("WebAuthNGetCancellationId")
	procWACancel       = modWebAuthn.NewProc("WebAuthNCancelCurrentOperation")

	modUser32               = windows.NewLazySystemDLL("user32.dll")
	procGetForegroundWindow = modUser32.NewProc("GetForegroundWindow")
)

// WebAuthn is the link to the key via webauthn.dll. The PIN and fingerprint
// are requested by a system dialog; Keyer never sees them.
type WebAuthn struct {
	// IDs is the device list for Devices; empty means all HID devices.
	// webauthn.dll selects the key for an assertion itself.
	IDs []config.USBID

	mu sync.Mutex // webauthn.dll runs one operation per window
}

// NewWebAuthn checks that webauthn.dll exists and the API version is at least 4.
func NewWebAuthn(ids ...config.USBID) (*WebAuthn, error) {
	v, err := WebAuthnAPIVersion()
	if err != nil {
		return nil, err
	}
	if v < waAPIMin {
		return nil, fmt.Errorf("%w: webauthn.dll API version %d, %d required (approximately Windows 11 22H2 or later)", ErrUnsupported, v, waAPIMin)
	}
	return &WebAuthn{IDs: ids}, nil
}

// WebAuthnAPIVersion calls WebAuthNGetApiVersionNumber.
func WebAuthnAPIVersion() (uint32, error) {
	if err := procWAVersion.Find(); err != nil {
		return 0, fmt.Errorf("webauthn.dll: %w", err)
	}
	r, _, _ := procWAVersion.Call()
	return uint32(r), nil
}

func (w *WebAuthn) Name() string { return "webauthn.dll" }

// MakeCredential is not supported on Windows: webauthn.dll does not enable
// hmac-secret without a resident key.
func (w *WebAuthn) MakeCredential(context.Context, CredentialRequest) (Credential, error) {
	return Credential{}, fmt.Errorf("%w: create the credential on Linux or macOS (keyer key add); Windows finds it on the key", ErrNotImplemented)
}

func errorName(hr uintptr) string {
	if procWAErrorName.Find() != nil {
		return ""
	}
	r, _, _ := procWAErrorName.Call(hr)
	if r == 0 {
		return ""
	}
	// The string lives in webauthn.dll; the address is read as a pointer
	// without converting uintptr to unsafe.Pointer.
	p := *(**uint16)(unsafe.Pointer(&r))
	return windows.UTF16PtrToString(p)
}

// HMACSecret returns the hmac-secret output on touch, always up=true and uv=required.
func (w *WebAuthn) HMACSecret(ctx context.Context, req AssertRequest) (*secret.Buffer, error) {
	if err := validRPID(req.RPID); err != nil {
		return nil, err
	}
	if len(req.CredID) == 0 || len(req.CredID) > maxCredID {
		return nil, errors.New("invalid cred_id length")
	}
	buf, buf2, _, err := w.assert(ctx, req.RPID, req.CredID, req.Salt, nil)
	if buf2 != nil {
		buf2.Destroy()
	}
	return buf, err
}

// Discover asks for the resident credential of rp_id: an empty allow list,
// so the key picks its own credential and webauthn.dll returns its user ID.
// webauthn.dll returns one assertion; with several credentials of the rp_id
// on the key it shows its own account choice.
func (w *WebAuthn) Discover(ctx context.Context, req DiscoverRequest) (Discovered, error) {
	if err := validRPID(req.RPID); err != nil {
		return Discovered{}, err
	}
	buf, buf2, uid, err := w.assert(ctx, req.RPID, nil, req.Salt, req.Salt2)
	if err != nil {
		return Discovered{}, err
	}
	d := Discovered{UserID: uid, HMAC: buf, HMAC2: buf2}
	if len(uid) == 0 || len(uid) > MaxUserID {
		d.Destroy()
		return Discovered{}, fmt.Errorf("%w: user ID is empty or longer than %d bytes", ErrProtocol, MaxUserID)
	}
	if req.Accept != nil && !req.Accept(uid) {
		d.Destroy()
		return Discovered{}, ErrNotAccepted
	}
	return d, nil
}

// assert runs WebAuthNAuthenticatorGetAssertion. An empty credID means an
// empty allow list (resident credential). A non-nil reqSalt2 is sent as the
// second salt and its output returned second.
func (w *WebAuthn) assert(ctx context.Context, rpID string, reqCredID []byte, reqSalt [32]byte, reqSalt2 *[32]byte) (*secret.Buffer, *secret.Buffer, []byte, error) {
	for _, p := range []*windows.LazyProc{procWAGetAssertion, procWAFreeAssert, procWACancelID, procWACancel} {
		if err := p.Find(); err != nil {
			return nil, nil, nil, fmt.Errorf("webauthn.dll: %w", err)
		}
	}
	if v, err := WebAuthnAPIVersion(); err != nil {
		return nil, nil, nil, err
	} else if v < waAPIMin {
		return nil, nil, nil, fmt.Errorf("%w: webauthn.dll API version %d", ErrUnsupported, v)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	timeout := waDefaultTimeout
	if dl, ok := ctx.Deadline(); ok {
		timeout = time.Until(dl)
		if timeout <= 0 {
			return nil, nil, nil, ErrTimeout
		}
	}

	challenge := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, challenge); err != nil {
		return nil, nil, nil, err
	}
	cdj, err := ClientDataJSON(rpID, challenge)
	if err != nil {
		return nil, nil, nil, err
	}
	rpid, err := windows.UTF16PtrFromString(rpID)
	if err != nil {
		return nil, nil, nil, err
	}
	hashAlg, _ := windows.UTF16PtrFromString("SHA-256")
	credType, _ := windows.UTF16PtrFromString("public-key")

	// Everything the structs point to lives in the Go heap and is pinned
	// until the call returns.
	credID := append([]byte(nil), reqCredID...)
	salt := new([32]byte)
	*salt = reqSalt
	defer secret.Wipe(salt[:])
	salt2 := new([32]byte)
	if reqSalt2 != nil {
		*salt2 = *reqSalt2
	}
	defer secret.Wipe(salt2[:])

	cd := &waClientData{Version: waClientDataV1, CbJSON: uint32(len(cdj)), PbJSON: &cdj[0], HashAlg: hashAlg}
	// An empty allow list lets the key choose its resident credential.
	var cred *waCredential
	creds := waCredentials{}
	if len(credID) > 0 {
		cred = &waCredential{Version: waCredentialV1, CbID: uint32(len(credID)), PbID: &credID[0], Type: credType}
		creds = waCredentials{Count: 1, List: cred}
	}
	hs := &waHMACSalt{CbFirst: 32, PbFirst: &salt[0]}
	if reqSalt2 != nil {
		hs.CbSecond, hs.PbSecond = 32, &salt2[0]
	}
	sv := &waSaltValues{Global: hs}
	cancelID := new(windows.GUID)
	opts := &waGetAssertionOptions{
		Version:        waGetAssertionOptionsV6,
		TimeoutMs:      uint32(timeout / time.Millisecond),
		Credentials:    creds,
		Attachment:     waAttachmentCrossPlatform,
		UV:             waUVRequired,
		Flags:          waFlagRawHMACSalt,
		HMACSaltValues: sv,
	}
	if r, _, _ := procWACancelID.Call(uintptr(unsafe.Pointer(cancelID))); r == 0 {
		opts.CancellationID = cancelID
	}

	var pin runtime.Pinner
	defer pin.Unpin()
	for _, p := range []any{cd, hs, sv, opts, cancelID, salt, salt2, &cdj[0], rpid, hashAlg, credType} {
		pin.Pin(p)
	}
	if cred != nil {
		pin.Pin(cred)
		pin.Pin(&credID[0])
	}

	// Canceling ctx dismisses the system dialog.
	done := make(chan struct{})
	defer close(done)
	if opts.CancellationID != nil {
		go func() {
			select {
			case <-ctx.Done():
				procWACancel.Call(uintptr(unsafe.Pointer(cancelID)))
			case <-done:
			}
		}()
	}

	hwnd, _, _ := procGetForegroundWindow.Call()
	var out *waAssertion
	hr, _, _ := procWAGetAssertion.Call(hwnd,
		uintptr(unsafe.Pointer(rpid)),
		uintptr(unsafe.Pointer(cd)),
		uintptr(unsafe.Pointer(opts)),
		uintptr(unsafe.Pointer(&out)))
	if out != nil {
		defer procWAFreeAssert.Call(uintptr(unsafe.Pointer(out)))
	}
	if uint32(hr) != 0 {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, nil, nil, ErrTimeout
		}
		return nil, nil, nil, HResultError(uint32(hr), errorName(hr))
	}
	buf, buf2, err := takeHMAC(out, credID, reqSalt2 != nil)
	if err != nil {
		return nil, nil, nil, err
	}
	var uid []byte
	if out.CbUserID != 0 && out.PbUserID != nil {
		uid = append([]byte(nil), unsafe.Slice(out.PbUserID, out.CbUserID)...)
	}
	return buf, buf2, uid, nil
}

// takeHMAC copies the 32-byte output (and the second one when two salts
// were sent) into secret.Buffers and wipes the copies in webauthn.dll memory
// before they are freed.
func takeHMAC(a *waAssertion, credID []byte, two bool) (*secret.Buffer, *secret.Buffer, error) {
	if a == nil {
		return nil, nil, fmt.Errorf("%w: empty assertion", ErrProtocol)
	}
	if a.Version < waAssertionHMACVersion || a.HMACSecret == nil {
		return nil, nil, fmt.Errorf("%w: assertion has no hmac-secret (version %d)", ErrUnsupported, a.Version)
	}
	if len(credID) > 0 && a.Credential.CbID != 0 && a.Credential.PbID != nil {
		got := unsafe.Slice(a.Credential.PbID, a.Credential.CbID)
		if string(got) != string(credID) {
			return nil, nil, fmt.Errorf("%w: key responded with another credential", ErrProtocol)
		}
	}
	h := a.HMACSecret
	if h.CbFirst != 32 || h.PbFirst == nil {
		if h.CbSecond != 0 && h.PbSecond != nil {
			secret.Wipe(unsafe.Slice(h.PbSecond, h.CbSecond))
		}
		return nil, nil, fmt.Errorf("%w: hmac-secret output length %d", ErrProtocol, h.CbFirst)
	}
	src := unsafe.Slice(h.PbFirst, 32)
	buf := secret.New(32)
	copy(buf.Bytes(), src)
	secret.Wipe(src)
	var buf2 *secret.Buffer
	if h.CbSecond != 0 && h.PbSecond != nil {
		src2 := unsafe.Slice(h.PbSecond, h.CbSecond)
		if two && h.CbSecond == 32 {
			buf2 = secret.New(32)
			copy(buf2.Bytes(), src2)
		}
		secret.Wipe(src2)
	}
	if two && buf2 == nil {
		buf.Destroy()
		return nil, nil, fmt.Errorf("%w: no second hmac-secret output", ErrProtocol)
	}
	return buf, buf2, nil
}
