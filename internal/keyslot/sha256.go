package keyslot

import (
	"encoding/binary"
	"math/bits"

	"github.com/spasontis/keyer/internal/secret"
)

// SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104) with state in locked
// memory. crypto/sha256 and crypto/hmac keep the key and data in internal
// heap buffers: a data block shorter than 64 bytes stays in the hash
// buffer, and the HMAC ipad and opad are reversible to the key. These
// buffers are neither locked nor zeroed, so the master key, the hmac-secret
// output, PRK and KEK never pass through them. Here all input, the block
// buffer, the message schedule and the chaining value live in a
// secret.Buffer and are zeroed in destroy.
//
// WARNING: the round working variables (a..h) live in registers and on the
// goroutine stack. The stack is not locked; these values are overwritten by
// later calls, but the language does not guarantee they are zeroed.

const (
	shaSize  = 32
	shaBlock = 64

	shaOffH   = 0
	shaOffX   = shaOffH + 8*4
	shaOffW   = shaOffX + shaBlock
	shaMemLen = shaOffW + 64*4
)

var shaK = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

var shaInit = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

// lockedSHA is SHA-256 over a locked buffer. The lengths (nx, n) are not
// secret and live in ordinary memory.
type lockedSHA struct {
	mem *secret.Buffer
	nx  int
	n   uint64
}

func newSHA() *lockedSHA {
	s := &lockedSHA{mem: secret.New(shaMemLen)}
	s.reset()
	return s
}

func (s *lockedSHA) reset() {
	m := s.mem.Bytes()
	secret.Wipe(m)
	for i, v := range shaInit {
		binary.BigEndian.PutUint32(m[shaOffH+4*i:], v)
	}
	s.nx, s.n = 0, 0
}

func (s *lockedSHA) write(p []byte) {
	s.n += uint64(len(p))
	x := s.mem.Bytes()[shaOffX : shaOffX+shaBlock]
	for len(p) > 0 {
		c := copy(x[s.nx:], p)
		s.nx += c
		p = p[c:]
		if s.nx == shaBlock {
			s.block()
			s.nx = 0
		}
	}
}

// sum appends the padding and writes the hash to out (32 bytes). The state
// after sum cannot be continued: reset is required.
func (s *lockedSHA) sum(out []byte) {
	m := s.mem.Bytes()
	x := m[shaOffX : shaOffX+shaBlock]
	bitLen := s.n << 3
	x[s.nx] = 0x80
	s.nx++
	if s.nx > shaBlock-8 {
		secret.Wipe(x[s.nx:])
		s.block()
		s.nx = 0
	}
	secret.Wipe(x[s.nx : shaBlock-8])
	binary.BigEndian.PutUint64(x[shaBlock-8:], bitLen)
	s.block()
	copy(out[:shaSize], m[shaOffH:shaOffH+shaSize])
}

func (s *lockedSHA) block() {
	m := s.mem.Bytes()
	x := m[shaOffX : shaOffX+shaBlock]
	w := m[shaOffW : shaOffW+64*4]
	be := binary.BigEndian
	for i := 0; i < 16; i++ {
		be.PutUint32(w[4*i:], be.Uint32(x[4*i:]))
	}
	for i := 16; i < 64; i++ {
		v1 := be.Uint32(w[4*(i-2):])
		v2 := be.Uint32(w[4*(i-15):])
		s1 := bits.RotateLeft32(v1, -17) ^ bits.RotateLeft32(v1, -19) ^ (v1 >> 10)
		s0 := bits.RotateLeft32(v2, -7) ^ bits.RotateLeft32(v2, -18) ^ (v2 >> 3)
		be.PutUint32(w[4*i:], s1+be.Uint32(w[4*(i-7):])+s0+be.Uint32(w[4*(i-16):]))
	}
	h := m[shaOffH : shaOffH+32]
	a, b, c, d := be.Uint32(h[0:]), be.Uint32(h[4:]), be.Uint32(h[8:]), be.Uint32(h[12:])
	e, f, g, hh := be.Uint32(h[16:]), be.Uint32(h[20:]), be.Uint32(h[24:]), be.Uint32(h[28:])
	for i := 0; i < 64; i++ {
		t1 := hh + (bits.RotateLeft32(e, -6) ^ bits.RotateLeft32(e, -11) ^ bits.RotateLeft32(e, -25)) +
			((e & f) ^ (^e & g)) + shaK[i] + be.Uint32(w[4*i:])
		t2 := (bits.RotateLeft32(a, -2) ^ bits.RotateLeft32(a, -13) ^ bits.RotateLeft32(a, -22)) +
			((a & b) ^ (a & c) ^ (b & c))
		hh, g, f, e, d, c, b, a = g, f, e, d+t1, c, b, a, t1+t2
	}
	be.PutUint32(h[0:], be.Uint32(h[0:])+a)
	be.PutUint32(h[4:], be.Uint32(h[4:])+b)
	be.PutUint32(h[8:], be.Uint32(h[8:])+c)
	be.PutUint32(h[12:], be.Uint32(h[12:])+d)
	be.PutUint32(h[16:], be.Uint32(h[16:])+e)
	be.PutUint32(h[20:], be.Uint32(h[20:])+f)
	be.PutUint32(h[24:], be.Uint32(h[24:])+g)
	be.PutUint32(h[28:], be.Uint32(h[28:])+hh)
}

func (s *lockedSHA) destroy() { s.mem.Destroy() }

// sha256Locked writes the SHA-256 of parts to out (32 bytes).
func sha256Locked(out []byte, parts ...[]byte) {
	s := newSHA()
	defer s.destroy()
	for _, p := range parts {
		s.write(p)
	}
	s.sum(out)
}

// hmacSHA256 writes HMAC-SHA256(key, parts) to out (32 bytes). out must not
// overlap key or parts.
func hmacSHA256(out, key []byte, parts ...[]byte) {
	pad := secret.New(shaBlock)
	defer pad.Destroy()
	p := pad.Bytes()
	if len(key) > shaBlock {
		sha256Locked(p[:shaSize], key)
	} else {
		copy(p, key)
	}
	for i := range p {
		p[i] ^= 0x36
	}
	inner := newSHA()
	defer inner.destroy()
	inner.write(p)
	for _, q := range parts {
		inner.write(q)
	}
	ih := secret.New(shaSize)
	defer ih.Destroy()
	inner.sum(ih.Bytes())
	for i := range p {
		p[i] ^= 0x36 ^ 0x5c
	}
	outer := newSHA()
	defer outer.destroy()
	outer.write(p)
	outer.write(ih.Bytes())
	outer.sum(out)
}
