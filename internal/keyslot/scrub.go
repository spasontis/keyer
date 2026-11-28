package keyslot

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"reflect"
	"unsafe"

	"github.com/spasontis/keyer/internal/secret"
)

// AES-GCM over the KEK. aes.NewCipher keeps the key schedule in a heap
// object (on amd64 the first 8 words of the AES-256 schedule equal the KEK),
// and cipher.NewGCM keeps the multiplication table derived from
// H = E(KEK, 0). The standard library does not zero them, so after use the
// objects are zeroed by a reflect walk: integer slices and arrays reachable
// from the object, and unsigned integer fields. Signed integers (round
// count, nonce and tag lengths) are left alone: they are not secret.
//
// Checks without which zeroing does not count as done (FAILED counts as
// LOCKED):
//   - at least 240 bytes are zeroed in the cipher object (the AES-256
//     encryption schedule): otherwise the standard library layout has
//     changed and the schedule is not where the walk looks for it;
//   - after zeroing, AES-256 with a fresh key yields the FIPS-197 C.3
//     vector: the walk did not touch shared package tables.

// ErrScrub means the AES key schedule was not zeroed.
var ErrScrub = errors.New("AES key schedule not zeroed: crypto/aes layout not recognized")

// minScheduleBytes is the AES-256 encryption schedule: 60 words of 4 bytes.
const minScheduleBytes = 60 * 4

// kekAEAD is AES-256-GCM over the KEK with zeroing of its state.
type kekAEAD struct {
	cipher.AEAD
	block cipher.Block
}

func gcm(key []byte) (*kekAEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		_ = scrubObjects(b)
		return nil, err
	}
	return &kekAEAD{AEAD: g, block: b}, nil
}

// destroy zeroes the key schedule and the GCM tables. An error means zeroing
// is not confirmed.
func (a *kekAEAD) destroy() error {
	if a == nil || a.block == nil {
		return nil
	}
	err := scrubObjects(a.block, a.AEAD)
	a.block, a.AEAD = nil, nil
	return err
}

func scrubObjects(block cipher.Block, rest ...any) error {
	s := &scrubber{seen: map[uintptr]bool{}}
	s.walk(reflect.ValueOf(block))
	blockBytes := s.zeroed
	for _, r := range rest {
		if r != nil {
			s.walk(reflect.ValueOf(r))
		}
	}
	if blockBytes < minScheduleBytes {
		return ErrScrub
	}
	return aesSelfTest()
}

// aesSelfTest checks FIPS-197, appendix C.3 (AES-256).
func aesSelfTest() error {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	pt, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	want, _ := hex.DecodeString("8ea2b7ca516745bfeafc49904b496089")
	b, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	var ct [16]byte
	b.Encrypt(ct[:], pt)
	if !bytes.Equal(ct[:], want) {
		return errors.New("AES fails the FIPS-197 vector after schedule zeroing: shared tables modified")
	}
	return nil
}

type scrubber struct {
	seen   map[uintptr]bool
	zeroed int
}

func isUnsignedKind(k reflect.Kind) bool {
	switch k {
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return true
	}
	return false
}

func isIntegerKind(k reflect.Kind) bool {
	switch k {
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return true
	}
	return isUnsignedKind(k)
}

func (s *scrubber) zero(p unsafe.Pointer, n uintptr) {
	if p == nil || n == 0 {
		return
	}
	secret.Wipe(unsafe.Slice((*byte)(p), n))
	s.zeroed += int(n)
}

// settable returns an addressable value that is writable even for an
// unexported field.
func settable(v reflect.Value) reflect.Value {
	if v.CanAddr() && !v.CanSet() {
		return reflect.NewAt(v.Type(), v.Addr().UnsafePointer()).Elem()
	}
	return v
}

func (s *scrubber) walk(v reflect.Value) {
	if !v.IsValid() {
		return
	}
	switch v.Kind() {
	case reflect.Interface:
		if !v.IsNil() {
			s.walk(v.Elem())
		}
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		p := v.Pointer()
		if s.seen[p] {
			return
		}
		s.seen[p] = true
		s.walk(v.Elem())
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			s.walk(v.Field(i))
		}
	case reflect.Array:
		if isIntegerKind(v.Type().Elem().Kind()) {
			if v.CanAddr() {
				s.zero(v.Addr().UnsafePointer(), v.Type().Size())
			}
			return
		}
		for i := 0; i < v.Len(); i++ {
			s.walk(v.Index(i))
		}
	case reflect.Slice:
		if v.IsNil() || v.Len() == 0 {
			return
		}
		if isIntegerKind(v.Type().Elem().Kind()) {
			up := v.UnsafePointer()
			if s.seen[uintptr(up)] {
				return
			}
			s.seen[uintptr(up)] = true
			s.zero(up, uintptr(v.Len())*v.Type().Elem().Size())
			return
		}
		for i := 0; i < v.Len(); i++ {
			s.walk(v.Index(i))
		}
	default:
		if isUnsignedKind(v.Kind()) && v.CanAddr() {
			settable(v).SetUint(0)
			s.zeroed += int(v.Type().Size())
		}
	}
}
