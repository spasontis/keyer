package app

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/fido"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/vault"
)

// openClose opens a place, writes empty settings (close reads them) and
// closes it again.
func (e *env) openClose(place string) {
	e.t.Helper()
	ctx := ctxT(e.t)
	e.must(e.a.Open(ctx, place, OpenOptions{}))
	if e.state(place) != vault.StateOpen {
		e.t.Fatal("not opened")
	}
	e.must(os.WriteFile(vault.SettingsPath(e.fake(place).MountPoint()), []byte(`{"format":1}`), 0o600))
	e.must(e.a.Close(ctx, place))
}

func (e *env) header(place string) *keyslot.Header {
	e.t.Helper()
	root, _ := e.p.layout.PlaceRoot(place)
	h, err := keyslot.ReadHeader(vault.Spec{Root: root}.HeaderPath())
	if err != nil {
		e.t.Fatal(err)
	}
	return h
}

// key add creates a resident credential and writes only a label mapping;
// a second key add on the same key is refused before anything is created,
// so a repeated command cannot replace the credential.
func TestKeyAddResident(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	e.must(e.a.KeyAdd(ctx, "key-1", false))
	if n := len(e.p.auth.rks["dev1"]); n != 1 {
		t.Fatalf("resident credentials on dev1: %d", n)
	}
	keys, err := config.LoadKeyList(e.p.layout.Keys())
	e.must(err)
	k, ok := keys.Key("key-1")
	if !ok || !k.Resident || len(k.UserID) != 16 || len(k.CredID) != 0 {
		t.Fatalf("key list entry %+v", k)
	}
	err = e.a.KeyAdd(ctx, "key-again", false)
	if err == nil || !strings.Contains(err.Error(), "already holds a Keyer credential") {
		t.Fatalf("second key add: %v", err)
	}
	if n := len(e.p.auth.rks["dev1"]); n != 1 {
		t.Fatalf("second key add created a credential: %d", n)
	}
	// Two keys inserted: refused before the probe.
	e.p.auth.insert("dev1", "dev2")
	calls := e.p.auth.calls
	if err := e.a.KeyAdd(ctx, "key-2", false); err == nil {
		t.Fatal("two keys inserted: accepted")
	}
	if e.p.auth.calls != calls {
		t.Fatal("two keys inserted: the key was queried")
	}
}

// A new machine has no keys.json: open, slot add and check still find the
// resident credential on the key, and the slot label comes from the header.
func TestResidentWithoutKeyList(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	phrase := e.setup()
	h := e.header("sessions")
	if rk := h.SlotsOf(keyslot.KindFIDO2RK); len(rk) != 1 || rk[0].Label != "key-1" || h.SlotsOf(keyslot.KindFIDO2) != nil {
		t.Fatalf("slots %+v", h.Slots)
	}
	e.must(os.Remove(e.p.layout.Keys()))
	e.startWatcher()
	e.p.auth.insert("dev1")
	e.openClose("sessions")

	// Slot add by the phrase for dev2, which is inserted alone.
	e.p.auth.insert("dev2")
	e.a.In = strings.NewReader(phrase + "\n")
	e.must(e.a.SlotAdd(ctx, "sessions", "spare", true))
	if s, ok := e.header("sessions").Slot("spare"); !ok || s.Kind != keyslot.KindFIDO2RK {
		t.Fatal("resident slot not added")
	}
	e.openClose("sessions")

	// The same key again: refused, the header keeps two key slots.
	e.a.In = strings.NewReader(phrase + "\n")
	if err := e.a.SlotAdd(ctx, "sessions", "twice", true); err == nil || !strings.Contains(err.Error(), "already has slot") {
		t.Fatalf("second slot for one key: %v", err)
	}
	// A key with a resident credential but no slot in this vault.
	e.p.auth.insert("dev3")
	e.must(e.a.KeyAdd(ctx, "stranger", false))
	if err := e.a.Open(ctx, "sessions", OpenOptions{}); !errors.Is(err, fido.ErrNoCredentials) {
		t.Fatalf("key without a slot: %v", err)
	}
	// A stranger key that answers first does not hide the enrolled one:
	// dev0 sorts before dev1, the open is answered by dev1.
	e.p.auth.insert("dev0")
	e.must(e.a.KeyAdd(ctx, "first-stranger", false))
	e.p.auth.insert("dev0", "dev1")
	e.openClose("sessions")
}

// Init without a label takes the keys.json label of the user ID; without an
// entry the label is key-<tag>.
func TestInitResidentLabel(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	e.must(e.a.KeyAdd(ctx, "work", false))
	e.must(e.a.Init(ctx, "a", ""))
	if _, ok := e.header("a").Slot("work"); !ok {
		t.Fatalf("slots %+v", e.header("a").Slots)
	}
	e.must(os.Remove(e.p.layout.Keys()))
	e.must(e.a.Init(ctx, "b", ""))
	s := e.header("b").SlotsOf(keyslot.KindFIDO2RK)
	if len(s) != 1 || !strings.HasPrefix(s[0].Label, "key-") || len(s[0].Label) != 12 {
		t.Fatalf("slots %+v", e.header("b").Slots)
	}
	// A label that keys.json gives another key is refused.
	e.p.auth.insert("dev2")
	e.must(e.a.KeyAdd(ctx, "other", false))
	e.p.auth.insert("dev1")
	if err := e.a.Init(ctx, "c", "other"); err == nil || !strings.Contains(err.Error(), "is not") {
		t.Fatalf("label of another key: %v", err)
	}
}

// Two Keyer credentials on one key: open refuses instead of picking one.
func TestOpenManyCredentials(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.setup()
	e.startWatcher()
	e.p.auth.rks["dev1"] = append(e.p.auth.rks["dev1"], []byte("0123456789abcdef"))
	e.p.auth.insert("dev1")
	if err := e.a.Open(ctx, "sessions", OpenOptions{}); !errors.Is(err, fido.ErrManyCredentials) {
		t.Fatalf("two credentials: %v", err)
	}
	if e.state("sessions") != vault.StateClosed {
		t.Fatal("vault opened")
	}
}

// keys.json with a credential ID keeps the earlier path: init by its label
// makes a fido2 slot; a resident slot added later does not stop that key,
// which has no resident credential, from opening the vault.
func TestLegacyKeyStillWorks(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	cred, err := e.p.auth.MakeCredential(ctx, fido.CredentialRequest{RPID: keyslot.RPID, UserName: "keyer", UserID: []byte{1}})
	e.must(err)
	e.must(config.SaveKeyList(e.p.layout.Keys(), &config.KeyList{Format: config.SettingsFormat, Keys: []config.Key{
		{Label: "old", RPID: keyslot.RPID, CredID: cred.ID},
	}}))
	e.must(e.a.Init(ctx, "sessions", ""))
	phrase := testPhrase
	if s, ok := e.header("sessions").Slot("old"); !ok || s.Kind != keyslot.KindFIDO2 {
		t.Fatalf("slots %+v", e.header("sessions").Slots)
	}
	e.p.auth.insert("dev2")
	e.must(e.a.KeyAdd(ctx, "new", false))
	e.a.In = strings.NewReader(phrase + "\n")
	e.must(e.a.SlotAdd(ctx, "sessions", "new", true))
	e.startWatcher()
	for _, dev := range []string{"dev1", "dev2"} {
		e.p.auth.insert(dev)
		e.openClose("sessions")
	}
	// check --touch: the label of the key with a credential ID selects it.
	e.p.auth.insert("dev1")
	e.out.Reset()
	_ = e.a.Check(ctx, CheckOptions{Touch: true, Key: "old"})
	if !strings.Contains(e.out.String(), `hmac-secret assertion "old": digest`) {
		t.Fatalf("check output:\n%s", e.out)
	}
	e.p.auth.insert("dev2")
	e.out.Reset()
	_ = e.a.Check(ctx, CheckOptions{Touch: true})
	if !strings.Contains(e.out.String(), `hmac-secret assertion ("new", resident, user `) {
		t.Fatalf("check output:\n%s", e.out)
	}
}

// A vault right after init has no settings.json; closing it is not an error.
func TestCloseWithoutSettings(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	e.must(e.a.KeyAdd(ctx, "key-1", false))
	e.must(e.a.Init(ctx, "fresh", "key-1"))
	e.startWatcher()
	e.must(e.a.Open(ctx, "fresh", OpenOptions{}))
	e.must(os.RemoveAll(vault.SettingsPath(e.fake("fresh").MountPoint())))
	e.must(e.a.Close(ctx, "fresh"))
	if e.state("fresh") == vault.StateOpen {
		t.Fatal("place left open")
	}
}

// Two keys inserted, the enrolled one stays in: slot add takes the touch of
// the enrolled key for M and the answer of the new key for the slot, with
// no swap, so places opened by the enrolled key stay open. The enrolled
// key answering again is skipped.
func TestSlotAddBothInserted(t *testing.T) {
	e := newEnv(t)
	ctx := ctxT(t)
	e.p.auth.insert("dev1")
	e.must(e.a.KeyAdd(ctx, "key-1", false))
	e.p.auth.insert("dev2")
	e.must(e.a.KeyAdd(ctx, "key-2", false))
	e.p.auth.insert("dev1")
	e.must(e.a.Init(ctx, "sessions", "key-1"))
	e.p.auth.insert("dev1", "dev2")
	swaps := 0
	e.p.auth.afterDiscover = func() {
		if devs, _ := e.p.auth.Devices(ctx); len(devs) != 2 {
			swaps++
		}
	}
	e.must(e.a.SlotAdd(ctx, "sessions", "key-2", false))
	e.p.auth.afterDiscover = nil
	if swaps != 0 {
		t.Fatal("a key was removed during slot add")
	}
	s, ok := e.header("sessions").Slot("key-2")
	if !ok || s.Kind != keyslot.KindFIDO2RK {
		t.Fatalf("slots %+v", e.header("sessions").Slots)
	}
	if strings.Contains(e.a.Err.(*bytes.Buffer).String(), "Leave only key") {
		t.Fatalf("asked for a swap:\n%s", e.a.Err)
	}
	// The new slot opens with dev2 alone.
	e.startWatcher()
	e.p.auth.insert("dev2")
	e.openClose("sessions")
}
