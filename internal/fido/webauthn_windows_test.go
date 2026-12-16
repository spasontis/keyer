package fido

import (
	"context"
	"errors"
	"testing"
	"unsafe"
)

// webauthn.h struct layout on 64-bit targets (amd64, arm64).
func TestWebAuthnLayout(t *testing.T) {
	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"WEBAUTHN_CREDENTIAL", unsafe.Sizeof(waCredential{}), 24},
		{"WEBAUTHN_CREDENTIALS", unsafe.Sizeof(waCredentials{}), 16},
		{"WEBAUTHN_EXTENSIONS", unsafe.Sizeof(waExtensions{}), 16},
		{"WEBAUTHN_CLIENT_DATA", unsafe.Sizeof(waClientData{}), 24},
		{"WEBAUTHN_HMAC_SECRET_SALT", unsafe.Sizeof(waHMACSalt{}), 32},
		{"WEBAUTHN_HMAC_SECRET_SALT_VALUES", unsafe.Sizeof(waSaltValues{}), 24},
		{"GET_ASSERTION_OPTIONS v6", unsafe.Sizeof(waGetAssertionOptions{}), 120},
		{"GET_ASSERTION_OPTIONS.pHmacSecretSaltValues", unsafe.Offsetof(waGetAssertionOptions{}.HMACSaltValues), 104},
		{"GET_ASSERTION_OPTIONS.pCancellationId", unsafe.Offsetof(waGetAssertionOptions{}.CancellationID), 72},
		{"WEBAUTHN_ASSERTION.pHmacSecret", unsafe.Offsetof(waAssertion{}.HMACSecret), 112},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestTakeHMAC(t *testing.T) {
	out := make([]byte, 32)
	for i := range out {
		out[i] = byte(i + 1)
	}
	id := []byte{1, 2, 3}
	a := &waAssertion{Version: 3, HMACSecret: &waHMACSalt{CbFirst: 32, PbFirst: &out[0]}}
	a.Credential.CbID, a.Credential.PbID = 3, &id[0]
	buf, buf2, err := takeHMAC(a, id, false)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Destroy()
	if buf2 != nil {
		t.Fatal("second output without a second salt")
	}
	if buf.Len() != 32 || buf.Bytes()[0] != 1 || buf.Bytes()[31] != 32 {
		t.Fatal("output copied incorrectly")
	}
	for _, b := range out {
		if b != 0 {
			t.Fatal("output copy in response memory not wiped")
		}
	}

	if _, _, err := takeHMAC(&waAssertion{Version: 2}, id, false); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("old response version: %v", err)
	}
	other := []byte{9}
	b := &waAssertion{Version: 3, HMACSecret: &waHMACSalt{CbFirst: 32, PbFirst: &out[0]}}
	b.Credential.CbID, b.Credential.PbID = 1, &other[0]
	if _, _, err := takeHMAC(b, id, false); !errors.Is(err, ErrProtocol) {
		t.Fatalf("foreign credential: %v", err)
	}
	short := &waAssertion{Version: 3, HMACSecret: &waHMACSalt{CbFirst: 16, PbFirst: &out[0]}}
	if _, _, err := takeHMAC(short, id, false); !errors.Is(err, ErrProtocol) {
		t.Fatalf("short output: %v", err)
	}
}

// Two salts: both outputs copied, both wiped in response memory; a
// response without the second output is refused.
func TestTakeHMACTwoSalts(t *testing.T) {
	out := make([]byte, 64)
	for i := range out {
		out[i] = byte(i + 1)
	}
	a := &waAssertion{Version: 3, HMACSecret: &waHMACSalt{CbFirst: 32, PbFirst: &out[0], CbSecond: 32, PbSecond: &out[32]}}
	buf, buf2, err := takeHMAC(a, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Destroy()
	defer buf2.Destroy()
	if buf.Bytes()[0] != 1 || buf2.Bytes()[0] != 33 || buf2.Bytes()[31] != 64 {
		t.Fatal("outputs copied incorrectly")
	}
	for _, b := range out {
		if b != 0 {
			t.Fatal("output copy in response memory not wiped")
		}
	}
	one := make([]byte, 32)
	if _, _, err := takeHMAC(&waAssertion{Version: 3, HMACSecret: &waHMACSalt{CbFirst: 32, PbFirst: &one[0]}}, nil, true); !errors.Is(err, ErrProtocol) {
		t.Fatalf("missing second output: %v", err)
	}
}

func TestWebAuthnRefusesCreate(t *testing.T) {
	w := &WebAuthn{}
	if _, err := w.MakeCredential(context.Background(), CredentialRequest{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("create on Windows: %v", err)
	}
}

// Input validation without touching the key: error before calling webauthn.dll.
func TestWebAuthnValidates(t *testing.T) {
	w := &WebAuthn{}
	if _, err := w.HMACSecret(context.Background(), AssertRequest{RPID: "", CredID: []byte{1}}); err == nil {
		t.Fatal("empty RP ID accepted")
	}
	if _, err := w.HMACSecret(context.Background(), AssertRequest{RPID: "keyer:"}); err == nil {
		t.Fatal("empty cred_id accepted")
	}
}

// The same sizes are checked at compile time: a negative difference of
// uintptr constants does not compile, so GOOS=windows go vet catches a
// mismatch without running on Windows.
const (
	_ = uintptr(unsafe.Sizeof(waGetAssertionOptions{})-120) + uintptr(120-unsafe.Sizeof(waGetAssertionOptions{}))
	_ = uintptr(unsafe.Offsetof(waGetAssertionOptions{}.HMACSaltValues)-104) + uintptr(104-unsafe.Offsetof(waGetAssertionOptions{}.HMACSaltValues))
	_ = uintptr(unsafe.Offsetof(waAssertion{}.HMACSecret)-112) + uintptr(112-unsafe.Offsetof(waAssertion{}.HMACSecret))
	_ = uintptr(unsafe.Sizeof(waHMACSalt{})-32) + uintptr(32-unsafe.Sizeof(waHMACSalt{}))
	_ = uintptr(unsafe.Sizeof(waClientData{})-24) + uintptr(24-unsafe.Sizeof(waClientData{}))
)
