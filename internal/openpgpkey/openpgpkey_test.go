package openpgpkey

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	kconfig "github.com/spasontis/keyer/internal/config"
	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/secret"
)

func fill(n int, b byte) *secret.Buffer {
	s := secret.New(n)
	for i := range s.Bytes() {
		s.Bytes()[i] = b + byte(i)
	}
	return s
}

func derive(t *testing.T, src Source, ikm *secret.Buffer, gen int) *Key {
	t.Helper()
	k, err := Derive(src, ikm, gen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Destroy)
	return k
}

// Guard: these values are the keys every repository encrypted with Keyer
// depends on. A change here means every derived key changed, the phrase key
// included: a dependency update or an edit of the fixed parameters that
// makes this test fail must not be released. The fingerprints decide
// whether old data still decrypts; the digest also catches changes in the
// self-signatures.
func TestDerivedKeysPinned(t *testing.T) {
	cases := []struct {
		name         string
		src          Source
		ikm          *secret.Buffer
		gen          int
		primary, sub string
		publicDigest string
	}{
		{"key gen 1", FromKey, fill(32, 1), 1,
			"A381BDC3FFC0A9E1C0A8945F4F08243CF796D768", "356B451B5C523C46684A9EDE96FC60CAEE863CD5",
			"3be89cd2cc18d63b92e9ec96c291f8fccaf1840cd883b9ec439df9702dc09f85"},
		{"key gen 2", FromKey, fill(32, 1), 2,
			"BB93F984581EF9C4CB4ADF1A3C1BED70AAA7FF0A", "7ABE70A164E18D4609CC8DDB9F9EDB6C26E4D8F2",
			"c498867c21213f5dc4439cf171625fa554305dbc64ce593631ee5db99f1e0533"},
		{"phrase gen 1", FromPhrase, fill(16, 1), 1,
			"134F4203A42847629C17ED1F94639F8394FC0E26", "4D1002C721E43B743737806342B56F43226D8C49",
			"be2451f11214162e1209539f5e9818d6a14f4cf99ae217752c027384a1ce40ea"},
	}
	for _, c := range cases {
		k := derive(t, c.src, c.ikm, c.gen)
		d, err := k.PublicDigest()
		if err != nil {
			t.Fatal(err)
		}
		if k.Fingerprint() != c.primary || k.SubkeyFingerprint() != c.sub || d != c.publicDigest {
			t.Errorf("%s: primary %s, subkey %s, public key SHA-256 %s", c.name, k.Fingerprint(), k.SubkeyFingerprint(), d)
		}
	}
}

// Different inputs, sources and generations give different keys; the same
// input gives the same key twice, byte for byte.
func TestDerivedKeysDiffer(t *testing.T) {
	seen := map[string]string{}
	add := func(name string, k *Key) {
		for _, fp := range []string{k.Fingerprint(), k.SubkeyFingerprint()} {
			if prev, dup := seen[fp]; dup {
				t.Fatalf("%s and %s share fingerprint %s", name, prev, fp)
			}
			seen[fp] = name
		}
	}
	add("key 1", derive(t, FromKey, fill(32, 1), 1))
	add("key 2", derive(t, FromKey, fill(32, 2), 1))
	add("key 1 gen 2", derive(t, FromKey, fill(32, 1), 2))
	add("phrase 1", derive(t, FromPhrase, fill(16, 1), 1))
	add("phrase 2", derive(t, FromPhrase, fill(16, 2), 1))

	a, b := derive(t, FromKey, fill(32, 7), 1), derive(t, FromKey, fill(32, 7), 1)
	var pa, pb, sa, sb bytes.Buffer
	if err := a.WritePublic(&pa, false); err != nil {
		t.Fatal(err)
	}
	if err := b.WritePublic(&pb, false); err != nil {
		t.Fatal(err)
	}
	if err := a.WriteSecret(&sa); err != nil {
		t.Fatal(err)
	}
	if err := b.WriteSecret(&sb); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pa.Bytes(), pb.Bytes()) || !bytes.Equal(sa.Bytes(), sb.Bytes()) {
		t.Fatal("same input, different key bytes")
	}
}

func TestDeriveRejects(t *testing.T) {
	for name, c := range map[string]struct {
		src Source
		n   int
		gen int
	}{
		"key with phrase length": {FromKey, 16, 1},
		"phrase with key length": {FromPhrase, 32, 1},
		"unknown source":         {"paper", 32, 1},
		"generation 0":           {FromKey, 32, 0},
		"generation too high":    {FromKey, 32, MaxGeneration + 1},
	} {
		if _, err := Derive(c.src, fill(c.n, 1), c.gen); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The PRF input of the OpenPGP key can never be a vault slot input: slot
// inputs are 32 bytes, and the generations differ from each other.
func TestPRFInputReserved(t *testing.T) {
	a, err := PRFInput(1)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := PRFInput(2)
	if len(a) == keyslot.PRFInputLen || bytes.Equal(a, b) {
		t.Fatalf("inputs %q %q", a, b)
	}
	if _, err := PRFInput(0); err == nil {
		t.Fatal("generation 0 accepted")
	}
}

// A generator that gives more than the seed, or a signature that asks for
// randomness, is an error rather than another key.
func TestSeedReaderOverdraw(t *testing.T) {
	r := &seedReader{b: make([]byte, 4)}
	var p [8]byte
	if n, err := r.Read(p[:]); n != 4 || err != nil || !r.done() {
		t.Fatalf("first read %d %v", n, err)
	}
	if _, err := r.Read(p[:]); err != ErrRandomness {
		t.Fatalf("second read %v", err)
	}
	if _, err := (noRandom{}).Read(p[:]); err != ErrRandomness {
		t.Fatal("noRandom gave randomness")
	}
}

// The public key parses back with the library: v4, legacy EdDSA, an
// encryption subkey, no expiry, the neutral user ID; encrypt and decrypt
// round-trip.
func TestDerivedKeyShape(t *testing.T) {
	k := derive(t, FromKey, fill(32, 3), 1)
	var pub, sec bytes.Buffer
	if err := k.WritePublic(&pub, true); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub.String(), "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		t.Fatalf("armor:\n%s", pub.String())
	}
	ring, err := openpgp.ReadArmoredKeyRing(&pub)
	if err != nil || len(ring) != 1 {
		t.Fatalf("parse: %v", err)
	}
	e := ring[0]
	if e.PrimaryKey.Version != 4 || e.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoEdDSA || !e.PrimaryKey.CreationTime.Equal(Created) {
		t.Fatalf("primary key %+v", e.PrimaryKey)
	}
	id, ok := e.Identities[UserID]
	if !ok || len(e.Identities) != 1 {
		t.Fatalf("identities %v", e.Identities)
	}
	if id.SelfSignature.KeyLifetimeSecs != nil && *id.SelfSignature.KeyLifetimeSecs != 0 {
		t.Fatal("key expires")
	}
	far := Created.Add(50 * 365 * 24 * time.Hour)
	enc, ok := e.EncryptionKey(far)
	if !ok || enc.PublicKey.PubKeyAlgo != packet.PubKeyAlgoECDH {
		t.Fatal("no encryption key valid in 50 years")
	}
	if err := k.WriteSecret(&sec); err != nil {
		t.Fatal(err)
	}
	secRing, err := openpgp.ReadKeyRing(&sec)
	if err != nil {
		t.Fatal(err)
	}
	var ct bytes.Buffer
	w, err := openpgp.Encrypt(&ct, ring, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("repository"))
	w.Close()
	md, err := openpgp.ReadMessage(&ct, secRing, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	_, _ = got.ReadFrom(md.UnverifiedBody)
	if got.String() != "repository" {
		t.Fatalf("decrypted %q", got.String())
	}
}

// gpg reads the derived key with the same fingerprints and decrypts what is
// encrypted to it. Skipped without gpg; the GnuPG home is a temp directory
// and its daemons are stopped at the end.
func TestDerivedKeyWithGPG(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("gpg check on Linux and macOS")
	}
	var gpg, gpgconf string
	for _, d := range []string{"/usr/bin", "/opt/homebrew/bin", "/usr/local/bin"} {
		if _, err := os.Stat(filepath.Join(d, "gpg")); err == nil {
			gpg, gpgconf = filepath.Join(d, "gpg"), filepath.Join(d, "gpgconf")
			break
		}
	}
	if gpg == "" {
		t.Skip("gpg not installed")
	}
	// A short path: the agent socket must fit into sun_path.
	home, err := os.MkdirTemp("", "kg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command(gpgconf, "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(stdin []byte, args ...string) string {
		t.Helper()
		cmd := exec.Command(gpg, append([]string{"--homedir", home, "--batch", "--no-tty", "--pinentry-mode", "error"}, args...)...)
		cmd.Stdin = bytes.NewReader(stdin)
		cmd.Env = []string{"LC_ALL=C", "HOME=" + home}
		out, err := cmd.Output()
		if err != nil {
			var stderr string
			if ee, ok := err.(*exec.ExitError); ok {
				stderr = string(ee.Stderr)
			}
			t.Fatalf("gpg %v: %v\n%s", args, err, stderr)
		}
		return string(out)
	}
	k := derive(t, FromPhrase, fill(16, 9), 1)
	var sec bytes.Buffer
	if err := k.WriteSecret(&sec); err != nil {
		t.Fatal(err)
	}
	run(sec.Bytes(), "--import")
	list := run(nil, "--with-colons", "--fingerprint", "--list-secret-keys")
	if !strings.Contains(list, "fpr:::::::::"+k.Fingerprint()+":") || !strings.Contains(list, "fpr:::::::::"+k.SubkeyFingerprint()+":") {
		t.Fatalf("gpg sees other fingerprints:\n%s", list)
	}
	ct := run([]byte("repository"), "--trust-model", "always", "--encrypt", "-R", k.Fingerprint())
	if got := run([]byte(ct), "--decrypt"); got != "repository" {
		t.Fatalf("gpg decrypted %q", got)
	}
}

// The recipients file is armored blocks one after another; all are read, a
// secret key block is refused.
func TestFingerprintsFile(t *testing.T) {
	a, b := derive(t, FromKey, fill(32, 4), 1), derive(t, FromPhrase, fill(16, 4), 1)
	var f bytes.Buffer
	if err := a.WritePublic(&f, true); err != nil {
		t.Fatal(err)
	}
	if err := b.WritePublic(&f, true); err != nil {
		t.Fatal(err)
	}
	got, err := Fingerprints(&f)
	if err != nil || len(got) != 2 || got[0] != a.Fingerprint() || got[1] != b.Fingerprint() {
		t.Fatalf("%v %v", got, err)
	}
	var sec, arm bytes.Buffer
	if err := a.WriteSecret(&sec); err != nil {
		t.Fatal(err)
	}
	w, _ := armor.Encode(&arm, openpgp.PrivateKeyType, nil)
	_, _ = w.Write(sec.Bytes())
	w.Close()
	if _, err := Fingerprints(&arm); err == nil {
		t.Fatal("secret key block accepted")
	}
	if _, err := Fingerprints(strings.NewReader("")); err == nil {
		t.Fatal("empty file accepted")
	}
}

// machine.json validates gpg_with_open against a copy of the limit:
// config cannot import this package.
func TestMaxGenerationMirrored(t *testing.T) {
	if kconfig.MaxGPGGeneration != MaxGeneration {
		t.Fatalf("kconfig.MaxGPGGeneration %d, MaxGeneration %d", kconfig.MaxGPGGeneration, MaxGeneration)
	}
}
