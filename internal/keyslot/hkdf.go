package keyslot

import (
	"errors"

	"github.com/spasontis/keyer/internal/secret"
)

// HKDF (RFC 5869) over HMAC-SHA256 from sha256.go: PRK, T(i) blocks and the
// output live in locked memory and are zeroed. crypto/hmac is not used: its
// internal buffers keep the key and input on the heap without zeroing.
// The implementation is checked against the RFC 5869 vectors.

// ErrHKDFLength means more than 255*32 bytes were requested.
var ErrHKDFLength = errors.New("hkdf: output length exceeds 8160 bytes")

// HKDFExtract is the extract step: PRK = HMAC-SHA256(salt, ikm).
func HKDFExtract(salt, ikm []byte) *secret.Buffer {
	var zero [shaSize]byte
	if len(salt) == 0 {
		salt = zero[:]
	}
	prk := secret.New(shaSize)
	hmacSHA256(prk.Bytes(), salt, ikm)
	return prk
}

// HKDFExpand is the expand step: T(i) = HMAC(PRK, T(i-1) || info || i).
func HKDFExpand(prk, info []byte, n int) (*secret.Buffer, error) {
	if n < 0 || n > 255*shaSize {
		return nil, ErrHKDFLength
	}
	out := secret.New(n)
	t := secret.New(shaSize)
	prev := secret.New(shaSize)
	defer t.Destroy()
	defer prev.Destroy()
	var last []byte
	pos := 0
	for i := byte(1); pos < n; i++ {
		hmacSHA256(t.Bytes(), prk, last, info, []byte{i})
		pos += copy(out.Bytes()[pos:], t.Bytes())
		copy(prev.Bytes(), t.Bytes())
		last = prev.Bytes()
	}
	return out, nil
}

// HKDF runs extract and expand. The intermediate PRK is zeroed.
func HKDF(ikm, salt, info []byte, n int) (*secret.Buffer, error) {
	prk := HKDFExtract(salt, ikm)
	defer prk.Destroy()
	return HKDFExpand(prk.Bytes(), info, n)
}

func wipe(b []byte) { secret.Wipe(b) }
