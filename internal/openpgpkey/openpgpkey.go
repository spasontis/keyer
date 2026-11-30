// Package openpgpkey derives an OpenPGP key from the hmac-secret output of a
// resident credential or from a recovery phrase. Nothing is stored: the same
// input gives the same key, with the same fingerprints, on every machine and
// at every time, so a repository encrypted to the key opens anywhere the
// hardware key or the phrase is at hand.
//
// The key is v4 (gpg 2.x does not read v6): an EdDSA primary key on
// Ed25519 for certification and signing, an ECDH subkey on Curve25519 for
// encryption, no expiry. Each of the two keys has its own HKDF seed, read
// through a reader that refuses to give more: the keys do not depend on the
// order or the amount of randomness the library reads, and a library change
// that reads more fails instead of changing the keys. Self-signatures take
// no randomness at all (Ed25519 signatures are deterministic, the salt
// notation is off), so the whole public key is reproducible, not only its
// fingerprints. The guard test pins both.
//
// WARNING: the key material passes through github.com/ProtonMail/go-crypto
// and github.com/cloudflare/circl, which keep it on the Go heap without
// locking or zeroing. Destroy zeroes what it can reach; copies inside the
// libraries are a residual risk, bounded by the short life of the process
// that derives the key.
package openpgpkey

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/secret"
)

// Source says where the input comes from. The HKDF labels differ by source,
// so a phrase and a key output that happened to share bytes would still give
// different keys.
type Source string

const (
	// FromKey is the 32-byte hmac-secret output of a resident credential
	// for the salt PRFSalt(PRFInput(gen)).
	FromKey Source = "key"
	// FromPhrase is the 16-byte entropy of a recovery phrase.
	FromPhrase Source = "phrase"
)

// Fixed parameters. Every one of them is part of the derived keys: changing
// any changes all keys at once, the phrase key included, and a repository
// encrypted to them can no longer be decrypted. The guard test pins them.
const (
	// createdUnix is the creation time of every derived key and of its
	// self-signatures: 2026-01-01 00:00:00 UTC. It is part of the
	// fingerprint and must stay in the past.
	createdUnix = 1767225600
	// UserID is the user ID of every derived key: neutral, so the public key
	// on a server names neither the person nor the machine.
	UserID = "keyer"
	// hkdfSalt is the HKDF salt of all OpenPGP seeds.
	hkdfSalt = "keyer/openpgp/v1"
	// MaxGeneration bounds the generation number.
	MaxGeneration = 9999
)

// Created is the creation time of every derived key.
var Created = time.Unix(createdUnix, 0).UTC()

// Errors.
var (
	ErrGeneration = errors.New("openpgp key generation: 1 to 9999")
	// ErrRandomness means the library read more randomness than the seed of
	// a key, or read it where none is expected. The key is not derived: the
	// result would not match the keys derived before.
	ErrRandomness = errors.New("openpgp key: the library asked for more randomness than the fixed seed")
)

// PRFInput is the PRF input whose hmac-secret output derives the key of
// generation gen. A new generation gives a new key from the same hardware
// key: the way to replace a key that leaked while the hardware key stays.
// The input is shorter than keyslot.PRFInputLen, so it cannot be the
// prf_input of a vault slot, and it differs from the check and probe inputs.
func PRFInput(gen int) ([]byte, error) {
	if gen < 1 || gen > MaxGeneration {
		return nil, ErrGeneration
	}
	return []byte(fmt.Sprintf("keyer/openpgp/v1/gen-%d", gen)), nil
}

// info is the HKDF info of one seed. The labels differ from the vault KEK
// labels (keyer/kek/v1, keyer/kek-phrase/v1) by prefix.
func info(src Source, gen int, part string) []byte {
	return []byte(fmt.Sprintf("keyer/openpgp-%s/v1/gen-%d/%s", src, gen, part))
}

// Key is a derived OpenPGP key.
type Key struct {
	e *openpgp.Entity
}

// Derive derives the key of generation gen from ikm. The caller keeps and
// destroys ikm.
func Derive(src Source, ikm *secret.Buffer, gen int) (*Key, error) {
	if gen < 1 || gen > MaxGeneration {
		return nil, ErrGeneration
	}
	switch {
	case src == FromKey && ikm.Len() == keyslot.HMACLen:
	case src == FromPhrase && ikm.Len() == keyslot.PhraseEntropy:
	default:
		return nil, fmt.Errorf("openpgp key: %d input bytes for source %q", ikm.Len(), src)
	}
	primarySeed, err := keyslot.HKDF(ikm.Bytes(), []byte(hkdfSalt), info(src, gen, "primary"), 32)
	if err != nil {
		return nil, err
	}
	defer primarySeed.Destroy()
	subSeed, err := keyslot.HKDF(ikm.Bytes(), []byte(hkdfSalt), info(src, gen, "subkey"), 32)
	if err != nil {
		return nil, err
	}
	defer subSeed.Destroy()
	return build(primarySeed.Bytes(), subSeed.Bytes())
}

func config(r io.Reader) *packet.Config {
	no := false
	return &packet.Config{
		Rand:                   r,
		Time:                   func() time.Time { return Created },
		DefaultHash:            crypto.SHA256,
		DefaultCipher:          packet.CipherAES256,
		DefaultCompressionAlgo: packet.CompressionNone,
		Algorithm:              packet.PubKeyAlgoEdDSA,
		Curve:                  packet.Curve25519,
		V6Keys:                 false,
		KeyLifetimeSecs:        0,
		SigLifetimeSecs:        0,
		// The salt notation would draw on Rand and make the self-signatures
		// differ between derivations.
		NonDeterministicSignaturesViaNotation: &no,
	}
}

func build(primarySeed, subSeed []byte) (*Key, error) {
	// The legacy EdDSA curve object: the package that holds it is internal,
	// and this is the exported function that returns it. The guard test
	// checks the algorithm and the curve OID of the result.
	curve, err := packet.GetEdDSACurveFromAlgID(packet.PubKeyAlgoMldsa65Ed25519)
	if err != nil {
		return nil, err
	}
	pr := &seedReader{b: primarySeed}
	edPriv, err := eddsa.GenerateKey(pr, curve)
	if err != nil {
		return nil, fmt.Errorf("openpgp primary key: %w", err)
	}
	if !pr.done() {
		return nil, ErrRandomness
	}
	primary := packet.NewEdDSAPrivateKey(Created, edPriv)
	e := &openpgp.Entity{
		PrimaryKey: &primary.PublicKey,
		PrivateKey: primary,
		Identities: map[string]*openpgp.Identity{},
	}
	k := &Key{e: e}
	if err := e.AddUserId(UserID, "", "", config(noRandom{})); err != nil {
		k.Destroy()
		return nil, err
	}
	sr := &seedReader{b: subSeed}
	if err := e.AddEncryptionSubkey(config(sr)); err != nil {
		k.Destroy()
		return nil, fmt.Errorf("openpgp subkey: %w", err)
	}
	if !sr.done() {
		k.Destroy()
		return nil, ErrRandomness
	}
	if err := k.check(); err != nil {
		k.Destroy()
		return nil, err
	}
	return k, nil
}

// check verifies the shape the rest of the system relies on: v4, EdDSA on
// Ed25519, one ECDH subkey on Curve25519, valid self-signatures.
func (k *Key) check() error {
	e := k.e
	if e.PrimaryKey.Version != 4 || e.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoEdDSA {
		return fmt.Errorf("openpgp key: primary key v%d algorithm %d", e.PrimaryKey.Version, e.PrimaryKey.PubKeyAlgo)
	}
	if c, err := e.PrimaryKey.Curve(); err != nil || c != packet.Curve25519 {
		return fmt.Errorf("openpgp key: primary key curve %q: %v", c, err)
	}
	if len(e.Subkeys) != 1 || e.Subkeys[0].PublicKey.PubKeyAlgo != packet.PubKeyAlgoECDH {
		return errors.New("openpgp key: no ECDH subkey")
	}
	if c, err := e.Subkeys[0].PublicKey.Curve(); err != nil || c != packet.Curve25519 {
		return fmt.Errorf("openpgp key: subkey curve %q: %v", c, err)
	}
	id, ok := e.Identities[UserID]
	if !ok {
		return errors.New("openpgp key: no user ID")
	}
	if err := e.PrimaryKey.VerifyUserIdSignature(UserID, e.PrimaryKey, id.SelfSignature); err != nil {
		return fmt.Errorf("openpgp key: user ID signature: %w", err)
	}
	if err := e.PrimaryKey.VerifyKeySignature(e.Subkeys[0].PublicKey, e.Subkeys[0].Sig); err != nil {
		return fmt.Errorf("openpgp key: subkey signature: %w", err)
	}
	return nil
}

// Fingerprint returns the fingerprint of the primary key: 40 hex digits,
// upper case, as gpg prints it and git-remote-gcrypt takes it.
func (k *Key) Fingerprint() string { return hexUpper(k.e.PrimaryKey.Fingerprint) }

// SubkeyFingerprint returns the fingerprint of the encryption subkey.
func (k *Key) SubkeyFingerprint() string { return hexUpper(k.e.Subkeys[0].PublicKey.Fingerprint) }

func hexUpper(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }

// WritePublic writes the public key, binary or ASCII-armored.
func (k *Key) WritePublic(w io.Writer, armored bool) error {
	if !armored {
		return k.e.Serialize(w)
	}
	aw, err := armor.Encode(w, openpgp.PublicKeyType, nil)
	if err != nil {
		return err
	}
	if err := k.e.Serialize(aw); err != nil {
		aw.Close()
		return err
	}
	if err := aw.Close(); err != nil {
		return err
	}
	_, err = io.WriteString(w, "\n")
	return err
}

// PublicDigest is SHA-256 of the binary public key: the guard test compares
// it, so any change in the serialized key, signatures included, is seen.
func (k *Key) PublicDigest() (string, error) {
	var b bytes.Buffer
	if err := k.WritePublic(&b, false); err != nil {
		return "", err
	}
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

// WriteSecret writes the secret key, binary and without a passphrase: it
// goes straight to the stdin pipe of gpg --import, never to a file. The
// self-signatures are written as derived, not made anew.
func (k *Key) WriteSecret(w io.Writer) error {
	return k.e.SerializePrivateWithoutSigning(w, nil)
}

// Destroy zeroes the secret scalars the key holds. Copies made inside the
// libraries are not reachable (package doc).
func (k *Key) Destroy() {
	if k == nil || k.e == nil {
		return
	}
	if p := k.e.PrivateKey; p != nil {
		if ed, ok := p.PrivateKey.(*eddsa.PrivateKey); ok {
			secret.Wipe(ed.D)
		}
	}
	for _, s := range k.e.Subkeys {
		if s.PrivateKey == nil {
			continue
		}
		if dh, ok := s.PrivateKey.PrivateKey.(*ecdh.PrivateKey); ok {
			secret.Wipe(dh.D)
		}
	}
	k.e = nil
}

// Fingerprints returns the primary key fingerprints of a file of armored
// public key blocks, one after another as keyer gpg public >> file writes
// them, in the form Fingerprint returns: the recipients file is checked
// against the derived key before anything is imported. A secret key block
// is refused: the file is meant to be copied around.
func Fingerprints(r io.Reader) ([]string, error) {
	// armor.Decode keeps reading from a *bufio.Reader it is given, so the
	// next block starts where the previous one ended.
	br := bufio.NewReader(r)
	var out []string
	for {
		block, err := armor.Decode(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if block.Type != openpgp.PublicKeyType {
			return nil, fmt.Errorf("openpgp: %s block, expected public keys only", block.Type)
		}
		ring, err := openpgp.ReadKeyRing(block.Body)
		if err != nil {
			return nil, err
		}
		for _, e := range ring {
			if e.PrivateKey != nil {
				return nil, errors.New("openpgp: secret key in a public key block")
			}
			out = append(out, hexUpper(e.PrimaryKey.Fingerprint))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("openpgp: no public keys")
	}
	return out, nil
}

// seedReader gives out one seed and nothing more.
type seedReader struct {
	b   []byte
	off int
}

func (r *seedReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, ErrRandomness
	}
	n := copy(p, r.b[r.off:])
	r.off += n
	return n, nil
}

func (r *seedReader) done() bool { return r.off == len(r.b) }

// noRandom is the generator of the self-signature over the user ID: it
// needs none.
type noRandom struct{}

func (noRandom) Read([]byte) (int, error) { return 0, ErrRandomness }
