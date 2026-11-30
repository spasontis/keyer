package keyslot

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/spasontis/keyer/internal/secret"
)

// fakeHMAC is the hmac-secret output of a fake key: HMAC(device key, salt).
func fakeHMAC(dev, salt []byte) *secret.Buffer {
	m := hmac.New(sha256.New, dev)
	m.Write(salt)
	return secret.Take(m.Sum(nil))
}

type fixture struct {
	h      *Header
	m      *secret.Buffer
	dev1   []byte
	dev2   []byte
	phrase *secret.Buffer // entropy
	text   *secret.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	h, m, err := NewHeader("gocryptfs")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{h: h, m: m, dev1: []byte("device-1"), dev2: []byte("device-2")}
	for i, dev := range [][]byte{f.dev1, f.dev2} {
		in, err := NewPRFInput()
		if err != nil {
			t.Fatal(err)
		}
		out := fakeHMAC(dev, in)
		label := []string{"key-1", "key-2"}[i]
		if _, err := h.AddFIDO2(m, label, []byte(label+"-cred"), in, out); err != nil {
			t.Fatal(err)
		}
		out.Destroy()
	}
	f.text, f.phrase, err = NewPhrase()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.AddPhrase(m, "recovery", f.phrase); err != nil {
		t.Fatal(err)
	}
	if err := h.Seal(m); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) out(s *Slot, dev []byte) *secret.Buffer { return fakeHMAC(dev, s.PRFInput) }

func reparse(t *testing.T, h *Header) *Header {
	t.Helper()
	data, err := h.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	return h2
}

func TestUnwrapEachSlot(t *testing.T) {
	f := newFixture(t)
	h := reparse(t, f.h)
	s1, _ := h.Slot("key-1")
	s2, _ := h.Slot("key-2")
	sp, _ := h.Slot("recovery")
	for _, c := range []struct {
		slot *Slot
		ikm  *secret.Buffer
	}{
		{s1, f.out(s1, f.dev1)},
		{s2, f.out(s2, f.dev2)},
		{sp, f.phrase},
	} {
		m, err := h.Unwrap(c.slot.ID, c.ikm)
		if err != nil {
			t.Fatalf("%s: %v", c.slot.Label, err)
		}
		if !m.Equal(f.m) {
			t.Fatalf("%s: master key differs", c.slot.Label)
		}
	}
}

func TestUnwrapWrongKey(t *testing.T) {
	f := newFixture(t)
	s1, _ := f.h.Slot("key-1")
	if _, err := f.h.Unwrap(s1.ID, f.out(s1, f.dev2)); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("other key: %v", err)
	}
	sp, _ := f.h.Slot("recovery")
	other, _, _ := NewPhrase()
	e, err := ParsePhrase(other.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.Unwrap(sp.ID, e); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("other phrase: %v", err)
	}
}

func TestTamperedHeader(t *testing.T) {
	cases := map[string]func(h *Header){
		"slot label":    func(h *Header) { h.Slots[1].Label = "forged" },
		"prf input":     func(h *Header) { h.Slots[1].PRFInput[0] ^= 1 },
		"slot removed":  func(h *Header) { h.Slots = h.Slots[:2] },
		"backend":       func(h *Header) { h.Backend = "hdiutil" },
		"slot wrapping": func(h *Header) { h.Slots[0].Wrapped[0] ^= 1 },
		"slot order": func(h *Header) {
			h.Slots[1], h.Slots[2] = h.Slots[2], h.Slots[1]
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			h := reparse(t, f.h)
			s1 := h.Slots[0]
			mut(h)
			_, err := h.Unwrap(s1.ID, f.out(&s1, f.dev1))
			if !errors.Is(err, ErrHeaderMAC) && !errors.Is(err, ErrUnwrap) {
				t.Fatalf("modified header opened: %v", err)
			}
		})
	}
}

func TestAddedSlotDetected(t *testing.T) {
	f := newFixture(t)
	h := reparse(t, f.h)
	// A foreign slot with another M is inserted into the header without
	// recomputing the MAC.
	h2, m2, _ := NewHeader("gocryptfs")
	h2.VaultID = h.VaultID
	in, _ := NewPRFInput()
	evil := []byte("foreign device")
	if _, err := h2.AddFIDO2(m2, "foreign", []byte("cred"), in, fakeHMAC(evil, in)); err != nil {
		t.Fatal(err)
	}
	h.Slots = append(h.Slots, h2.Slots[0])
	if _, err := h.Unwrap(h2.Slots[0].ID, fakeHMAC(evil, in)); !errors.Is(err, ErrHeaderMAC) {
		t.Fatalf("added slot opened the vault: %v", err)
	}
	s1 := h.Slots[0]
	if _, err := h.Unwrap(s1.ID, f.out(&s1, f.dev1)); !errors.Is(err, ErrHeaderMAC) {
		t.Fatalf("header MAC did not detect the added slot: %v", err)
	}
}

func TestForeignVaultID(t *testing.T) {
	f := newFixture(t)
	h := reparse(t, f.h)
	h.VaultID = bytes.Repeat([]byte{7}, VaultIDLen)
	s1 := h.Slots[0]
	if _, err := h.Unwrap(s1.ID, f.out(&s1, f.dev1)); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("foreign vault_id: %v", err)
	}
}

func TestNoMAC(t *testing.T) {
	f := newFixture(t)
	f.h.MAC = nil
	s1 := f.h.Slots[0]
	if _, err := f.h.Unwrap(s1.ID, f.out(&s1, f.dev1)); !errors.Is(err, ErrNoMAC) {
		t.Fatalf("no MAC: %v", err)
	}
}

func TestVaultPassword(t *testing.T) {
	f := newFixture(t)
	p1, err := VaultPassword(f.m, f.h.VaultID)
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := VaultPassword(f.m, f.h.VaultID)
	if p1.Len() != PasswordLen || !p1.Equal(p2) {
		t.Fatalf("password: length %d, deterministic %v", p1.Len(), p1.Equal(p2))
	}
	for _, c := range p1.Bytes() {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			t.Fatalf("character %q is not base64url", c)
		}
	}
	p3, _ := VaultPassword(f.m, bytes.Repeat([]byte{1}, VaultIDLen))
	if p1.Equal(p3) {
		t.Fatal("password does not depend on vault_id")
	}
	// The password differs from KEK and MAC: different info labels.
	k, _ := HKDF(f.m.Bytes(), f.h.VaultID, []byte(infoHeaderMAC), 32)
	if bytes.Contains(p1.Bytes(), k.Bytes()) {
		t.Fatal("password equals the MAC key")
	}
}

func TestRemoveSlot(t *testing.T) {
	f := newFixture(t)
	if err := f.h.RemoveSlot("key-2"); err != nil {
		t.Fatal(err)
	}
	if f.h.MAC != nil {
		t.Fatal("MAC not cleared after removal")
	}
	if err := f.h.Seal(f.m); err != nil {
		t.Fatal(err)
	}
	s1 := f.h.Slots[0]
	if _, err := f.h.Unwrap(s1.ID, f.out(&s1, f.dev1)); err != nil {
		t.Fatal(err)
	}
	_ = f.h.RemoveSlot("recovery")
	if err := f.h.RemoveSlot("key-1"); !errors.Is(err, ErrLastSlot) {
		t.Fatalf("last slot: %v", err)
	}
}

func TestParseHeaderStrict(t *testing.T) {
	f := newFixture(t)
	good, _ := f.h.Marshal()
	bad := map[string][]byte{
		"unknown field":          bytes.Replace(good, []byte(`"format": 1`), []byte(`"format": 1, "x": 1`), 1),
		"trailing data":          append(append([]byte{}, good...), []byte(`{}`)...),
		"format 2":               bytes.Replace(good, []byte(`"format": 1`), []byte(`"format": 2`), 1),
		"slot kind":              bytes.Replace(good, []byte(`"kind": "phrase"`), []byte(`"kind": "paper"`), 1),
		"rp_id":                  bytes.Replace(good, []byte(`"rp_id": "keyer:"`), []byte(`"rp_id": "evil:"`), 1),
		"empty":                  []byte(``),
		"too long":               bytes.Repeat([]byte(" "), MaxHeader+1),
		"wrapping is not base64": bytes.Replace(good, []byte(`"wrapped": "`), []byte(`"wrapped": "!`), 1),
	}
	for name, data := range bad {
		if _, err := ParseHeader(data); err == nil {
			t.Errorf("%s: header accepted", name)
		}
	}
	if _, err := ParseHeader(good); err != nil {
		t.Fatal(err)
	}
}

func TestWriteReadHeader(t *testing.T) {
	f := newFixture(t)
	p := t.TempDir() + "/keyer.json"
	if err := WriteHeader(p, f.h); err != nil {
		t.Fatal(err)
	}
	h, err := ReadHeader(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Verify(f.m); err != nil {
		t.Fatal(err)
	}
}

func FuzzParseHeader(f *testing.F) {
	h, m, _ := NewHeader("gocryptfs")
	in, _ := NewPRFInput()
	_, _ = h.AddFIDO2(m, "key", []byte("cred"), in, fakeHMAC([]byte("d"), in))
	_ = h.Seal(m)
	good, _ := h.Marshal()
	f.Add(good)
	rin, _ := h.ResidentPRFInput()
	_, _ = h.AddFIDO2RK(m, "key-rk", []byte("user"), rin, fakeHMAC([]byte("d"), rin))
	_ = h.Seal(m)
	rk, _ := h.Marshal()
	f.Add(rk)
	f.Add([]byte(`{"format":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := ParseHeader(data)
		if err != nil {
			return
		}
		// An accepted header survives encoding and a second parse.
		out, err := h.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseHeader(out); err != nil {
			t.Fatalf("second parse: %v", err)
		}
	})
}

// header-format1.json was written by the code before resident slots
// existed (commit b838950), with a fake key and a test phrase. It must keep
// opening: a header copy off the machine is never rewritten by an upgrade.
const (
	goldenM      = "fcdc87db1d51afc03d5ce28e5d2fddce1db505ed73b5fc4618daee211e281f27"
	goldenPhrase = "641A-EW5Z-X2QQ-NX6N-S1N6-A164-CZKT"
)

func TestFormat1HeaderStillOpens(t *testing.T) {
	h, err := ReadHeader("testdata/header-format1.json")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString(goldenM)
	s, _ := h.Slot("key-1")
	m, err := h.Unwrap(s.ID, fakeHMAC([]byte("device-1"), s.PRFInput))
	if err != nil {
		t.Fatalf("key slot: %v", err)
	}
	if !bytes.Equal(m.Bytes(), want) {
		t.Fatal("key slot: master key differs")
	}
	e, err := ParsePhrase([]byte(goldenPhrase))
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := h.Slot("recovery")
	m2, err := h.Unwrap(sp.ID, e)
	if err != nil {
		t.Fatalf("phrase slot: %v", err)
	}
	if !m2.Equal(m) {
		t.Fatal("phrase slot: master key differs")
	}

	// A resident slot added to the old header leaves the old slots opening.
	in, err := h.ResidentPRFInput()
	if err != nil {
		t.Fatal(err)
	}
	uid := []byte("0123456789abcdef")
	if _, err := h.AddFIDO2RK(m, "key-rk", uid, in, fakeHMAC([]byte("device-rk"), in)); err != nil {
		t.Fatal(err)
	}
	if err := h.Seal(m); err != nil {
		t.Fatal(err)
	}
	h = reparse(t, h)
	if h.Format != Format {
		t.Fatalf("format changed to %d", h.Format)
	}
	s, _ = h.Slot("key-1")
	if _, err := h.Unwrap(s.ID, fakeHMAC([]byte("device-1"), s.PRFInput)); err != nil {
		t.Fatalf("key slot after resident slot: %v", err)
	}
	rk, ok := h.SlotByUserID(uid)
	if !ok {
		t.Fatal("resident slot not found by user ID")
	}
	m3, err := h.Unwrap(rk.ID, fakeHMAC([]byte("device-rk"), in))
	if err != nil || !bytes.Equal(m3.Bytes(), want) {
		t.Fatalf("resident slot: %v", err)
	}
}

// Resident slots share one prf_input, so one touch serves all of them; a
// second slot for the same user ID, a foreign key and a slot that names a
// credential ID are refused.
func TestResidentSlots(t *testing.T) {
	h, m, err := NewHeader("gocryptfs")
	if err != nil {
		t.Fatal(err)
	}
	in, err := h.ResidentPRFInput()
	if err != nil {
		t.Fatal(err)
	}
	u1, u2 := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 64)
	if _, err := h.AddFIDO2RK(m, "key-1", u1, in, fakeHMAC([]byte("d1"), in)); err != nil {
		t.Fatal(err)
	}
	in2, _ := h.ResidentPRFInput()
	if !bytes.Equal(in, in2) {
		t.Fatal("second resident slot gets another prf_input")
	}
	if _, err := h.AddFIDO2RK(m, "key-2", u2, in2, fakeHMAC([]byte("d2"), in2)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AddFIDO2RK(m, "key-3", u1, in, fakeHMAC([]byte("d1"), in)); err == nil {
		t.Fatal("second slot for the same user ID")
	}
	other, _ := NewPRFInput()
	if _, err := h.AddFIDO2RK(m, "key-4", []byte{4}, other, fakeHMAC([]byte("d4"), other)); err == nil {
		t.Fatal("resident slot with another prf_input")
	}
	if err := h.Seal(m); err != nil {
		t.Fatal(err)
	}
	h = reparse(t, h)
	s2, _ := h.SlotByUserID(u2)
	if _, err := h.Unwrap(s2.ID, fakeHMAC([]byte("d1"), in)); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("other key on slot key-2: %v", err)
	}
	if got, err := h.Unwrap(s2.ID, fakeHMAC([]byte("d2"), in)); err != nil || !got.Equal(m) {
		t.Fatalf("key-2: %v", err)
	}

	good, _ := h.Marshal()
	bad := map[string][]byte{
		"cred_id in a resident slot": bytes.Replace(good, []byte(`"kind": "fido2-rk",`), []byte(`"kind": "fido2-rk", "cred_id": "AQ==",`), 1),
		"user_id in a fido2 slot":    bytes.Replace(good, []byte(`"kind": "fido2-rk"`), []byte(`"kind": "fido2"`), 1),
		"user_id too long":           bytes.Replace(good, []byte(`"user_id": "AQEBAQEBAQEBAQEBAQEBAQ=="`), []byte(`"user_id": "`+base64.StdEncoding.EncodeToString(make([]byte, 65))+`"`), 1),
		"user_id duplicate":          bytes.Replace(good, []byte(`"user_id": "AQEBAQEBAQEBAQEBAQEBAQ=="`), []byte(`"user_id": "`+base64.StdEncoding.EncodeToString(u2)+`"`), 1),
		"prf_input differs":          bytes.Replace(good, []byte(base64.StdEncoding.EncodeToString(in)), []byte(base64.StdEncoding.EncodeToString(other)), 1),
	}
	for name, data := range bad {
		if bytes.Equal(data, good) {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := ParseHeader(data); err == nil {
			t.Errorf("%s: header accepted", name)
		}
	}
}
