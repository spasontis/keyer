package keyslot

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/rand"
	"reflect"
	"testing"
	"unsafe"
)

// The local SHA-256 is compared with crypto/sha256 at lengths around block
// and padding boundaries, and HMAC with crypto/hmac, including keys longer
// than a block.
func TestLockedSHA256MatchesStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, n := range []int{0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 4097} {
		data := make([]byte, n)
		r.Read(data)
		var got [32]byte
		// Writing in parts exercises carry-over through the block buffer.
		sha256Locked(got[:], data[:n/3], data[n/3:n/2], data[n/2:])
		if want := sha256.Sum256(data); got != want {
			t.Fatalf("length %d: %x, expected %x", n, got, want)
		}
	}
}

func TestLockedSHA256Vectors(t *testing.T) {
	// FIPS 180-4, examples "abc" and the empty string.
	for in, want := range map[string]string{
		"":    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	} {
		var got [32]byte
		sha256Locked(got[:], []byte(in))
		if hex.EncodeToString(got[:]) != want {
			t.Fatalf("%q: %x", in, got)
		}
	}
}

func TestHMACMatchesStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for _, kl := range []int{0, 1, 32, 63, 64, 65, 131} {
		for _, ml := range []int{0, 5, 64, 200} {
			key, msg := make([]byte, kl), make([]byte, ml)
			r.Read(key)
			r.Read(msg)
			var got [32]byte
			hmacSHA256(got[:], key, msg[:ml/2], msg[ml/2:])
			m := hmac.New(sha256.New, key)
			m.Write(msg)
			if !bytes.Equal(got[:], m.Sum(nil)) {
				t.Fatalf("key %d, message %d: mismatch with crypto/hmac", kl, ml)
			}
		}
	}
}

// RFC 4231, case 2.
func TestHMACRFC4231(t *testing.T) {
	var got [32]byte
	hmacSHA256(got[:], []byte("Jefe"), []byte("what do ya want for nothing?"))
	if hex.EncodeToString(got[:]) != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" {
		t.Fatalf("%x", got)
	}
}

// containsKey searches memory reachable from the cipher object for the key,
// as is and with bytes swapped within words: the schedule is stored as words.
func containsKey(t *testing.T, obj any, key []byte) bool {
	t.Helper()
	swapped := make([]byte, len(key))
	for i := 0; i+4 <= len(key); i += 4 {
		binary.LittleEndian.PutUint32(swapped[i:], binary.BigEndian.Uint32(key[i:]))
	}
	found := false
	var visit func(v reflect.Value)
	seen := map[uintptr]bool{}
	visit = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface:
			if !v.IsNil() {
				visit(v.Elem())
			}
		case reflect.Pointer:
			if v.IsNil() || seen[v.Pointer()] {
				return
			}
			seen[v.Pointer()] = true
			visit(v.Elem())
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				visit(v.Field(i))
			}
		case reflect.Slice, reflect.Array:
			if !isIntegerKind(v.Type().Elem().Kind()) {
				return
			}
			var mem []byte
			if v.Kind() == reflect.Slice {
				if v.Len() == 0 {
					return
				}
				mem = unsafe.Slice((*byte)(v.UnsafePointer()), uintptr(v.Len())*v.Type().Elem().Size())
			} else if v.CanAddr() {
				mem = unsafe.Slice((*byte)(v.Addr().UnsafePointer()), v.Type().Size())
			}
			if bytes.Contains(mem, key) || bytes.Contains(mem, swapped) {
				found = true
			}
		}
	}
	visit(reflect.ValueOf(obj))
	return found
}

// The key schedule is reachable by the walk before zeroing and gone after
// it; AES still passes the FIPS-197 vector after zeroing.
func TestGCMDestroyWipesKeySchedule(t *testing.T) {
	key := bytes.Repeat([]byte{0xA5, 0x3C, 0x5A, 0xC3}, 8)
	a, err := gcm(key)
	if err != nil {
		t.Fatal(err)
	}
	block, g := a.block, a.AEAD
	if !containsKey(t, block, key) {
		t.Fatal("key not found in the cipher object: the zeroing check does not see the schedule")
	}
	nonce := make([]byte, NonceLen)
	ct := g.Seal(nil, nonce, []byte("data"), nil)
	if err := a.destroy(); err != nil {
		t.Fatal(err)
	}
	if containsKey(t, block, key) || containsKey(t, g, key) {
		t.Fatal("key remains in the cipher object after zeroing")
	}
	if _, err := g.Open(nil, nonce, ct, nil); err == nil {
		t.Fatal("zeroed cipher still opens the ciphertext")
	}
	if err := aesSelfTest(); err != nil {
		t.Fatal(err)
	}
	b2, _ := aes.NewCipher(key)
	var out [16]byte
	b2.Encrypt(out[:], make([]byte, 16))
	if out == ([16]byte{}) {
		t.Fatal("new cipher does not work after zeroing the old one")
	}
}

func TestScrubRejectsUnknownLayout(t *testing.T) {
	if err := scrubObjects(fakeBlock{}); err != ErrScrub {
		t.Fatalf("expected ErrScrub, got %v", err)
	}
}

type fakeBlock struct{}

func (fakeBlock) BlockSize() int          { return 16 }
func (fakeBlock) Encrypt(dst, src []byte) { copy(dst, src) }
func (fakeBlock) Decrypt(dst, src []byte) { copy(dst, src) }
