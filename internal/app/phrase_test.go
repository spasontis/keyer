package app

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

var fprRe = regexp.MustCompile(`OpenPGP key ([0-9A-F]{40})`)

// paperReader answers the Enter prompt, then types the phrase shown in out,
// changed by edit: PhraseNew reads stdin only after it prints, so out is
// read in the same goroutine.
type paperReader struct {
	out  *bytes.Buffer
	edit func(string) string
	buf  []byte
	line int
}

func (r *paperReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		switch r.line {
		case 0:
			r.buf = []byte("\n")
		default:
			r.buf = []byte(r.edit(phraseRe.FindString(r.out.String())) + "\n")
		}
		r.line++
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func TestPhraseNew(t *testing.T) {
	e := newEnv(t)
	// Typed back in lower case without hyphens: the same phrase.
	e.a.In = &paperReader{out: e.out, edit: func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "-", " ")) }}
	e.must(e.a.PhraseNew())
	out := e.out.String()
	phrase := phraseRe.FindString(out)
	if phrase == "" {
		t.Fatalf("phrase not printed:\n%s", out)
	}
	if !strings.Contains(out, clearScreen) || strings.Index(out, clearScreen) < strings.Index(out, phrase) {
		t.Fatalf("screen not cleared after the phrase:\n%q", out)
	}
	// The fingerprint shown is the one gpg public --phrase derives.
	e.out.Reset()
	e.a.In = strings.NewReader(phrase + "\n")
	e.must(e.a.GPGPublic(ctxT(t), GPGOptions{Phrase: true}))
	m := fprRe.FindStringSubmatch(e.a.Err.(*bytes.Buffer).String())
	if m == nil || !strings.Contains(out, "OpenPGP key of the phrase "+m[1]) {
		t.Fatalf("gpg public --phrase fingerprint %v not in:\n%s", m, out)
	}
}

func TestPhraseNewRefusesMisspelledPaper(t *testing.T) {
	e := newEnv(t)
	e.a.In = &paperReader{out: e.out, edit: func(s string) string {
		b := []byte(s)
		if b[0] == 'A' {
			b[0] = 'B'
		} else {
			b[0] = 'A'
		}
		return string(b)
	}}
	if err := e.a.PhraseNew(); err == nil || !strings.Contains(err.Error(), "nothing is issued") {
		t.Fatalf("misspelled paper: %v", err)
	}
	if strings.Contains(e.out.String(), "ok:") {
		t.Fatal("ok printed for a misspelled paper")
	}
}

func TestPhraseNewRefusesNonTerminal(t *testing.T) {
	e := newEnv(t)
	e.a.Terminal = func(any) bool { return false }
	if err := e.a.PhraseNew(); err == nil {
		t.Fatal("phrase would go to a non-terminal")
	}
}
