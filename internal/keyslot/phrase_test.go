package keyslot

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestPhraseRoundTrip(t *testing.T) {
	for i := 0; i < 200; i++ {
		text, e, err := NewPhrase()
		if err != nil {
			t.Fatal(err)
		}
		if text.Len() != PhraseLen || bytes.Count(text.Bytes(), []byte("-")) != 6 {
			t.Fatalf("text %q", text.Bytes())
		}
		got, err := ParsePhrase(text.Bytes())
		if err != nil {
			t.Fatalf("%q: %v", text.Bytes(), err)
		}
		if !got.Equal(e) {
			t.Fatal("entropy mismatch")
		}
	}
}

func TestPhraseNormalization(t *testing.T) {
	e := bytes.Repeat([]byte{0xA5}, PhraseEntropy)
	text := encodePhrase(e)
	s := string(text.Bytes())
	variants := []string{
		strings.ToLower(s),
		strings.ReplaceAll(s, "-", " "),
		strings.ReplaceAll(s, "-", "") + "\n",
		strings.NewReplacer("0", "O", "1", "I").Replace(s),
		strings.NewReplacer("1", "l").Replace(strings.ToLower(s)),
	}
	for _, v := range variants {
		got, err := ParsePhrase([]byte(v))
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		if !bytes.Equal(got.Bytes(), e) {
			t.Fatalf("%q: entropy differs", v)
		}
	}
}

func TestPhraseTypoDetected(t *testing.T) {
	text, _, _ := NewPhrase()
	orig := append([]byte(nil), text.Bytes()...)
	missed := 0
	total := 0
	for i, c := range orig {
		if c == '-' {
			continue
		}
		for _, r := range []byte(crockford) {
			if r == c {
				continue
			}
			b := append([]byte(nil), orig...)
			b[i] = r
			total++
			if _, err := ParsePhrase(b); err == nil {
				missed++
			}
		}
	}
	// 12 check bits: miss rate about 1/4096 (estimate); a few at most over
	// 868 substitutions.
	if missed > 5 {
		t.Fatalf("missed typos: %d of %d", missed, total)
	}
	bad := [][]byte{
		[]byte("AAAA-AAAA"),
		append(append([]byte(nil), orig...), 'A'),
		bytes.Replace(orig, orig[:1], []byte("U"), 1),
	}
	for _, b := range bad {
		if _, err := ParsePhrase(b); err == nil {
			t.Fatalf("%q accepted", b)
		}
	}
}

func FuzzParsePhrase(f *testing.F) {
	text, _, _ := NewPhrase()
	f.Add(append([]byte(nil), text.Bytes()...))
	f.Add([]byte("0000-0000-0000-0000-0000-0000-0000"))
	f.Fuzz(func(t *testing.T, in []byte) {
		e, err := ParsePhrase(in)
		if err != nil {
			return
		}
		again, err := ParsePhrase(encodePhrase(e.Bytes()).Bytes())
		if err != nil || !again.Equal(e) {
			t.Fatalf("canonical text not parsed: %v", err)
		}
	})
}

func TestParsePhraseReasons(t *testing.T) {
	text, e, err := NewPhrase()
	if err != nil {
		t.Fatal(err)
	}
	defer text.Destroy()
	defer e.Destroy()
	good := string(text.Bytes())
	flip := []byte(good)
	if flip[0] == 'A' {
		flip[0] = 'B'
	} else {
		flip[0] = 'A'
	}
	for _, c := range []struct{ in, want string }{
		{"\xd1\x84\xd1\x8b", "keyboard layout"},
		{good[:10], "characters typed"},
		{good + "A", "more than"},
		{"U" + good[1:], "not in the phrase alphabet"},
	} {
		_, err := ParsePhrase([]byte(c.in))
		if !errors.Is(err, ErrPhrase) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, expected %q", c.want, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), good[:4]) {
			t.Errorf("%q: the error shows the phrase", c.want)
		}
	}
	// One changed character: either the alphabet check or the check bits.
	if _, err := ParsePhrase(flip); !errors.Is(err, ErrPhrase) {
		t.Errorf("mistyped character: %v", err)
	}
}
