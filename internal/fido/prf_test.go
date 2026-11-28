package fido

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestPRFSalt(t *testing.T) {
	in := []byte("input")
	want := sha256.Sum256(append([]byte("WebAuthn PRF\x00"), in...))
	if got := PRFSalt(in); got != want {
		t.Fatalf("salt %x, want %x", got, want)
	}
	// Empty input: SHA-256("WebAuthn PRF\x00").
	got := PRFSalt(nil)
	if hex.EncodeToString(got[:]) == hex.EncodeToString(make([]byte, 32)) {
		t.Fatal("empty salt")
	}
	if PRFSalt([]byte("a")) == PRFSalt([]byte("b")) {
		t.Fatal("salt does not depend on input")
	}
}
