package fido

import "crypto/sha256"

// prfPrefix is the WebAuthn PRF extension prefix (W3C WebAuthn L3, §10.1.4).
const prfPrefix = "WebAuthn PRF"

// PRFSalt turns an input into an hmac-secret salt in PRF form:
// SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input). webauthn.dll without the raw salt
// flag and browsers compute it the same way, so the output matches on all three OSes.
func PRFSalt(input []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(prfPrefix))
	h.Write([]byte{0})
	h.Write(input)
	var out [32]byte
	h.Sum(out[:0])
	return out
}
