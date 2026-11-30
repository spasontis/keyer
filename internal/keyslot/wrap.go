package keyslot

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/spasontis/keyer/internal/secret"
)

// Key derivation labels. Changed only together with Format.
const (
	infoKEK       = "keyer/kek/v1"
	infoKEKPhrase = "keyer/kek-phrase/v1"
	infoPassword  = "keyer/vault-password/v1"
	infoHeaderMAC = "keyer/header-mac/v1"
	// PasswordLen is the backend password length: unpadded base64url of 32
	// bytes.
	PasswordLen = 43
)

// Open errors.
var (
	ErrUnwrap    = errors.New("slot not unwrapped: other key, other vault or modified header")
	ErrHeaderMAC = errors.New("header MAC mismatch: slots replaced")
	ErrNoMAC     = errors.New("header has no MAC")
	ErrLastSlot  = errors.New("the last slot cannot be removed")
)

// NewHeader creates a header without slots and the master key M.
func NewHeader(backend string) (*Header, *secret.Buffer, error) {
	return newHeader(rand.Reader, backend)
}

func newHeader(r io.Reader, backend string) (*Header, *secret.Buffer, error) {
	if !validName(backend) {
		return nil, nil, fmt.Errorf("%w: backend", ErrHeader)
	}
	id := make([]byte, VaultIDLen)
	if _, err := io.ReadFull(r, id); err != nil {
		return nil, nil, err
	}
	m := secret.New(MasterKeyLen)
	if _, err := io.ReadFull(r, m.Bytes()); err != nil {
		m.Destroy()
		return nil, nil, err
	}
	return &Header{Format: Format, VaultID: id, Backend: backend, Slots: []Slot{}}, m, nil
}

// NewPRFInput returns a random PRF input for a new key slot.
func NewPRFInput() ([]byte, error) {
	b := make([]byte, PRFInputLen)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

func (h *Header) newSlotID() (string, error) {
	for i := 0; i < 16; i++ {
		var b [SlotIDLen / 2]byte
		if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
			return "", err
		}
		id := hex.EncodeToString(b[:])
		if _, dup := h.Slot(id); !dup {
			return id, nil
		}
	}
	return "", errors.New("no free slot ID found")
}

// deriveKEK computes KEK = HKDF-SHA256(IKM, salt=vault_id, info=label || slot_id).
func deriveKEK(kind string, ikm, vaultID []byte, slotID string) (*secret.Buffer, error) {
	var info string
	switch kind {
	// A resident slot shares the label: its KEK differs by slot_id and its
	// AAD by kind, and the hmac-secret output differs by credential.
	case KindFIDO2, KindFIDO2RK:
		info = infoKEK
	case KindPhrase:
		info = infoKEKPhrase
	default:
		return nil, fmt.Errorf("%w: kind", ErrHeader)
	}
	return HKDF(ikm, vaultID, []byte(info+slotID), 32)
}

func (h *Header) addSlot(m *secret.Buffer, s Slot, ikm []byte) (*Slot, error) {
	if m.Len() != MasterKeyLen {
		return nil, errors.New("master key has invalid length")
	}
	if len(h.Slots) >= MaxSlots {
		return nil, fmt.Errorf("more than %d slots", MaxSlots)
	}
	if _, dup := h.Slot(s.Label); dup {
		return nil, fmt.Errorf("slot with label %q already exists", s.Label)
	}
	if err := ValidLabel(s.Label); err != nil {
		return nil, err
	}
	id, err := h.newSlotID()
	if err != nil {
		return nil, err
	}
	s.ID = id
	kek, err := deriveKEK(s.Kind, ikm, h.VaultID, s.ID)
	if err != nil {
		return nil, err
	}
	defer kek.Destroy()
	s.Nonce = make([]byte, NonceLen)
	if _, err := io.ReadFull(rand.Reader, s.Nonce); err != nil {
		return nil, err
	}
	aad, err := h.slotAAD(&s)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(kek.Bytes())
	if err != nil {
		return nil, err
	}
	s.Wrapped = aead.Seal(nil, s.Nonce, m.Bytes(), aad)
	if err := aead.destroy(); err != nil {
		return nil, err
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	h.Slots = append(h.Slots, s)
	h.MAC = nil
	return &h.Slots[len(h.Slots)-1], nil
}

// AddFIDO2 wraps M with the hmac-secret output H. The MAC is cleared: Seal
// is called after all slots are added.
func (h *Header) AddFIDO2(m *secret.Buffer, label string, credID, prfInput []byte, hmacOut *secret.Buffer) (*Slot, error) {
	if hmacOut.Len() != HMACLen {
		return nil, errors.New("hmac-secret output has invalid length")
	}
	return h.addSlot(m, Slot{
		Kind: KindFIDO2, Label: label, RPID: RPID,
		CredID: append([]byte(nil), credID...), PRFInput: append([]byte(nil), prfInput...),
	}, hmacOut.Bytes())
}

// ResidentPRFInput returns the PRF input of the resident slots: the one
// already in the header, or a new random one for the first resident slot.
// All resident slots of a vault share it (Validate).
func (h *Header) ResidentPRFInput() ([]byte, error) {
	if rk := h.SlotsOf(KindFIDO2RK); len(rk) > 0 {
		return append([]byte(nil), rk[0].PRFInput...), nil
	}
	return NewPRFInput()
}

// AddFIDO2RK wraps M with the hmac-secret output H of a resident
// credential, named by its user ID. prfInput comes from ResidentPRFInput.
func (h *Header) AddFIDO2RK(m *secret.Buffer, label string, userID, prfInput []byte, hmacOut *secret.Buffer) (*Slot, error) {
	if hmacOut.Len() != HMACLen {
		return nil, errors.New("hmac-secret output has invalid length")
	}
	if _, dup := h.SlotByUserID(userID); dup {
		return nil, errors.New("the key already has a slot in this vault")
	}
	if rk := h.SlotsOf(KindFIDO2RK); len(rk) > 0 && !bytes.Equal(rk[0].PRFInput, prfInput) {
		return nil, errors.New("prf_input differs from the other resident slots")
	}
	return h.addSlot(m, Slot{
		Kind: KindFIDO2RK, Label: label, RPID: RPID,
		UserID: append([]byte(nil), userID...), PRFInput: append([]byte(nil), prfInput...),
	}, hmacOut.Bytes())
}

// AddPhrase wraps M with the recovery phrase entropy.
func (h *Header) AddPhrase(m *secret.Buffer, label string, entropy *secret.Buffer) (*Slot, error) {
	if entropy.Len() != PhraseEntropy {
		return nil, errors.New("phrase entropy has invalid length")
	}
	return h.addSlot(m, Slot{Kind: KindPhrase, Label: label}, entropy.Bytes())
}

// Unwrap unwraps M with a slot and verifies the header MAC. ikm is the
// hmac-secret output for a key slot or the phrase entropy.
func (h *Header) Unwrap(slotID string, ikm *secret.Buffer) (*secret.Buffer, error) {
	if h.MAC == nil {
		return nil, ErrNoMAC
	}
	s, ok := h.Slot(slotID)
	if !ok {
		return nil, fmt.Errorf("slot %q not found", slotID)
	}
	kek, err := deriveKEK(s.Kind, ikm.Bytes(), h.VaultID, s.ID)
	if err != nil {
		return nil, err
	}
	defer kek.Destroy()
	aad, err := h.slotAAD(s)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(kek.Bytes())
	if err != nil {
		return nil, err
	}
	m := secret.New(MasterKeyLen)
	out, err := aead.Open(m.Bytes()[:0], s.Nonce, s.Wrapped, aad)
	if derr := aead.destroy(); derr != nil {
		m.Destroy()
		return nil, derr
	}
	if err != nil || len(out) != MasterKeyLen {
		m.Destroy()
		return nil, ErrUnwrap
	}
	if err := h.Verify(m); err != nil {
		m.Destroy()
		return nil, err
	}
	return m, nil
}

func (h *Header) mac(m *secret.Buffer) ([]byte, error) {
	k, err := HKDF(m.Bytes(), h.VaultID, []byte(infoHeaderMAC), 32)
	if err != nil {
		return nil, err
	}
	defer k.Destroy()
	c, err := h.canonical()
	if err != nil {
		return nil, err
	}
	// The MAC is not secret; the MAC key passes only through locked memory.
	out := make([]byte, shaSize)
	hmacSHA256(out, k.Bytes(), c)
	return out, nil
}

// Seal computes the header MAC: HMAC-SHA256(HKDF(M, info=header-mac), canonical).
func (h *Header) Seal(m *secret.Buffer) error {
	if len(h.Slots) == 0 {
		return errors.New("header has no slots")
	}
	mac, err := h.mac(m)
	if err != nil {
		return err
	}
	h.MAC = mac
	return nil
}

// Verify checks the header MAC.
func (h *Header) Verify(m *secret.Buffer) error {
	if h.MAC == nil {
		return ErrNoMAC
	}
	mac, err := h.mac(m)
	if err != nil {
		return err
	}
	if !hmac.Equal(mac, h.MAC) {
		return ErrHeaderMAC
	}
	return nil
}

// RemoveSlot removes a slot by ID or label and clears the MAC.
// The last slot cannot be removed.
func (h *Header) RemoveSlot(idOrLabel string) error {
	for i := range h.Slots {
		if h.Slots[i].ID == idOrLabel || h.Slots[i].Label == idOrLabel {
			if len(h.Slots) == 1 {
				return ErrLastSlot
			}
			h.Slots = append(h.Slots[:i], h.Slots[i+1:]...)
			h.MAC = nil
			return nil
		}
	}
	return fmt.Errorf("slot %q not found", idOrLabel)
}

// VaultPassword derives the backend password: base64url(HKDF(M,
// salt=vault_id, info=vault-password)), 43 characters.
func VaultPassword(m *secret.Buffer, vaultID []byte) (*secret.Buffer, error) {
	raw, err := HKDF(m.Bytes(), vaultID, []byte(infoPassword), 32)
	if err != nil {
		return nil, err
	}
	defer raw.Destroy()
	pw := secret.New(PasswordLen)
	base64.RawURLEncoding.Encode(pw.Bytes(), raw.Bytes())
	return pw, nil
}
