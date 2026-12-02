package app

import (
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/spasontis/keyer/internal/keyslot"
	"github.com/spasontis/keyer/internal/openpgpkey"
	"github.com/spasontis/keyer/internal/secret"
)

// clearScreen moves the cursor home, clears the screen and the scrollback
// (ESC[3J: Terminal.app, iTerm2, xterm, VTE), so the issued phrase does not
// stay on the screen after it is written down.
const clearScreen = "\x1b[H\x1b[2J\x1b[3J"

// readPhrase reads a recovery phrase from the terminal or a stdin pipe and
// returns its entropy.
func (a *App) readPhrase() (*secret.Buffer, error) {
	in, err := a.readSecret("Phrase: ", 128)
	if err != nil {
		return nil, err
	}
	e, err := keyslot.ParsePhrase(in.Bytes())
	in.Destroy()
	return e, err
}

// PhraseNew implements keyer phrase new: issues the one recovery phrase.
// Nothing is written to disk or to the key: the phrase exists only on paper,
// and init, slot add and gpg take it from there. The phrase is shown once,
// the screen is cleared, and the phrase typed back from the paper must match
// before the fingerprint of the phrase OpenPGP key is shown, so a misspelled
// paper is caught now and not on the day it is needed.
func (a *App) PhraseNew() error {
	if !a.isTerminal(a.Out) {
		return errors.New("the phrase is printed only to a terminal: stdout is not a terminal")
	}
	if err := a.P.Harden(); err != nil {
		return fmt.Errorf("process hardening: %w", err)
	}
	text, entropy, err := keyslot.NewPhrase()
	if err != nil {
		return err
	}
	defer text.Destroy()
	defer entropy.Destroy()
	fmt.Fprint(a.Out, "Recovery phrase. Write it on paper and keep it off this machine; it is not shown again:\n\n    ")
	_, _ = a.Out.Write(text.Bytes())
	fmt.Fprint(a.Out, "\n\nPress Enter when it is written down: the screen is cleared.")
	ack, err := readLine(a.In, 128)
	if err != nil {
		return err
	}
	ack.Destroy()
	fmt.Fprint(a.Out, clearScreen)
	fmt.Fprintln(a.Out, "Type the phrase from the paper.")
	typed, err := a.readPhrase()
	if err != nil {
		return fmt.Errorf("the typed phrase: %w: nothing is issued, run keyer phrase new again", err)
	}
	defer typed.Destroy()
	if subtle.ConstantTimeCompare(typed.Bytes(), entropy.Bytes()) != 1 {
		return errors.New("the typed phrase differs from the issued one: nothing is issued, run keyer phrase new again")
	}
	k, err := openpgpkey.Derive(openpgpkey.FromPhrase, entropy, 1)
	if err != nil {
		return err
	}
	defer k.Destroy()
	fmt.Fprintf(a.Out, "ok: the paper is correct. OpenPGP key of the phrase %s, encryption subkey %s, generation 1\n", k.Fingerprint(), k.SubkeyFingerprint())
	fmt.Fprintln(a.Out, "Next: keyer gpg public --phrase for the public key, keyer init <place> for a vault.")
	return nil
}
