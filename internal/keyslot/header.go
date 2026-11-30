// Package keyslot implements the vault header keyer.json, key slots and
// recovery phrase slots, and key derivation. The master key M is never
// written to disk in the clear.
package keyslot

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode"
	"unicode/utf8"
)

// Header format constants.
const (
	Format     = 1
	KindFIDO2  = "fido2"
	KindPhrase = "phrase"
	// KindFIDO2RK is a slot of a resident credential: named by the user ID
	// the key returns, not by a credential ID. The kind is new within
	// Format 1: format is part of every slot AAD, so raising it would make
	// the existing slots, the phrase slot among them, unopenable.
	KindFIDO2RK  = "fido2-rk"
	VaultIDLen   = 16
	MasterKeyLen = 32
	PRFInputLen  = 32
	HMACLen      = 32
	NonceLen     = 12
	WrappedLen   = MasterKeyLen + 16
	MACLen       = 32
	SlotIDLen    = 8 // hex characters
	MaxSlots     = 16
	MaxCredIDLen = 1024
	MaxUserIDLen = 64 // CTAP2 limit of user.id
	MaxLabelLen  = 64
	MaxHeader    = 64 << 10
	// RPID is the relying party ID of Keyer credentials.
	RPID = "keyer:"
)

// ErrHeader means the header failed format validation.
var ErrHeader = errors.New("vault header corrupted")

// Header is the public part of a vault, the keyer.json file.
type Header struct {
	Format  int    `json:"format"`
	VaultID []byte `json:"vault_id"`
	Backend string `json:"backend"`
	Slots   []Slot `json:"slots"`
	MAC     []byte `json:"mac,omitempty"`
}

// Slot is a wrapping of the master key by one key or phrase.
type Slot struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Label    string `json:"label"`
	RPID     string `json:"rp_id,omitempty"`
	CredID   []byte `json:"cred_id,omitempty"`
	UserID   []byte `json:"user_id,omitempty"`
	PRFInput []byte `json:"prf_input,omitempty"`
	Nonce    []byte `json:"nonce"`
	Wrapped  []byte `json:"wrapped"`
}

// canonical is the header encoding without MAC; the MAC is computed over it.
func (h *Header) canonical() ([]byte, error) {
	c := *h
	c.MAC = nil
	return json.Marshal(&c)
}

// slotAAD is canonical header without slots || 0 || slot_id || 0 || slot kind.
func (h *Header) slotAAD(s *Slot) ([]byte, error) {
	base, err := json.Marshal(struct {
		Format  int    `json:"format"`
		VaultID []byte `json:"vault_id"`
		Backend string `json:"backend"`
	}{h.Format, h.VaultID, h.Backend})
	if err != nil {
		return nil, err
	}
	aad := append(base, 0)
	aad = append(aad, s.ID...)
	aad = append(aad, 0)
	aad = append(aad, s.Kind...)
	return aad, nil
}

// Slot finds a slot by ID or label.
func (h *Header) Slot(idOrLabel string) (*Slot, bool) {
	for i := range h.Slots {
		if h.Slots[i].ID == idOrLabel || h.Slots[i].Label == idOrLabel {
			return &h.Slots[i], true
		}
	}
	return nil, false
}

// SlotByUserID finds a resident credential slot by user ID.
func (h *Header) SlotByUserID(uid []byte) (*Slot, bool) {
	for i := range h.Slots {
		if h.Slots[i].Kind == KindFIDO2RK && bytes.Equal(h.Slots[i].UserID, uid) {
			return &h.Slots[i], true
		}
	}
	return nil, false
}

// SlotsOf returns the slots of one kind in header order.
func (h *Header) SlotsOf(kind string) []*Slot {
	var out []*Slot
	for i := range h.Slots {
		if h.Slots[i].Kind == kind {
			out = append(out, &h.Slots[i])
		}
	}
	return out
}

// Validate checks the format without the key. Verify checks the MAC.
func (h *Header) Validate() error {
	if h.Format != Format {
		return fmt.Errorf("%w: format %d, expected %d", ErrHeader, h.Format, Format)
	}
	if len(h.VaultID) != VaultIDLen {
		return fmt.Errorf("%w: vault_id", ErrHeader)
	}
	if !validName(h.Backend) {
		return fmt.Errorf("%w: backend", ErrHeader)
	}
	if len(h.Slots) > MaxSlots {
		return fmt.Errorf("%w: more than %d slots", ErrHeader, MaxSlots)
	}
	if h.MAC != nil && len(h.MAC) != MACLen {
		return fmt.Errorf("%w: mac", ErrHeader)
	}
	ids := map[string]bool{}
	labels := map[string]bool{}
	users := map[string]bool{}
	var rkInput []byte
	for i := range h.Slots {
		s := &h.Slots[i]
		if err := s.validate(); err != nil {
			return fmt.Errorf("%w: slot %d: %v", ErrHeader, i, err)
		}
		if ids[s.ID] || labels[s.Label] {
			return fmt.Errorf("%w: slot %d is a duplicate", ErrHeader, i)
		}
		ids[s.ID], labels[s.Label] = true, true
		if s.Kind != KindFIDO2RK {
			continue
		}
		// The salt goes to the key before it is known which key answers:
		// one touch opens the vault only if every resident slot expects
		// the same salt.
		if rkInput == nil {
			rkInput = s.PRFInput
		} else if !bytes.Equal(rkInput, s.PRFInput) {
			return fmt.Errorf("%w: slot %d: resident slots have different prf_input", ErrHeader, i)
		}
		if users[string(s.UserID)] {
			return fmt.Errorf("%w: slot %d: user_id is a duplicate", ErrHeader, i)
		}
		users[string(s.UserID)] = true
	}
	return nil
}

func (s *Slot) validate() error {
	if len(s.ID) != SlotIDLen {
		return errors.New("id")
	}
	if _, err := hex.DecodeString(s.ID); err != nil {
		return errors.New("id")
	}
	if err := ValidLabel(s.Label); err != nil {
		return err
	}
	if len(s.Nonce) != NonceLen || len(s.Wrapped) != WrappedLen {
		return errors.New("wrapping")
	}
	switch s.Kind {
	case KindFIDO2:
		if s.RPID != RPID {
			return errors.New("rp_id")
		}
		if len(s.CredID) == 0 || len(s.CredID) > MaxCredIDLen {
			return errors.New("cred_id")
		}
		if s.UserID != nil {
			return errors.New("user_id in a credential ID slot")
		}
		if len(s.PRFInput) != PRFInputLen {
			return errors.New("prf_input")
		}
	case KindFIDO2RK:
		if s.RPID != RPID {
			return errors.New("rp_id")
		}
		if s.CredID != nil {
			return errors.New("cred_id in a resident slot")
		}
		if len(s.UserID) == 0 || len(s.UserID) > MaxUserIDLen {
			return errors.New("user_id")
		}
		if len(s.PRFInput) != PRFInputLen {
			return errors.New("prf_input")
		}
	case KindPhrase:
		if s.RPID != "" || s.CredID != nil || s.UserID != nil || s.PRFInput != nil {
			return errors.New("extra fields in a phrase slot")
		}
	default:
		return errors.New("kind")
	}
	return nil
}

// ValidLabel validates a slot or key label: 1-64 characters, no control
// characters and no path separators.
func ValidLabel(l string) error {
	n := utf8.RuneCountInString(l)
	if n == 0 || n > MaxLabelLen || !utf8.ValidString(l) {
		return errors.New("label: 1 to 64 characters")
	}
	for _, r := range l {
		if unicode.IsControl(r) || r == '/' || r == '\\' {
			return errors.New("label: invalid character")
		}
	}
	return nil
}

func validName(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// ParseHeader parses keyer.json strictly: unknown fields and trailing data
// after the object are errors.
func ParseHeader(data []byte) (*Header, error) {
	if len(data) > MaxHeader {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrHeader, MaxHeader)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var h Header
	if err := dec.Decode(&h); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeader, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: data after the object", ErrHeader)
	}
	if err := h.Validate(); err != nil {
		return nil, err
	}
	return &h, nil
}

// Marshal encodes the header for the file.
func (h *Header) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ReadHeader reads and parses the header.
func ReadHeader(path string) (*Header, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxHeader+1))
	if err != nil {
		return nil, err
	}
	return ParseHeader(data)
}

// WriteHeader writes the header atomically: temp file 0600, fsync, rename.
func WriteHeader(path string, h *Header) error {
	if err := h.Validate(); err != nil {
		return err
	}
	data, err := h.Marshal()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".keyer.json.*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
