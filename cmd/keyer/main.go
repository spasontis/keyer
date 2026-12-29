// Keyer unlocks session vaults with a FIDO2 key touch and closes them when
// the key is removed.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/spasontis/keyer/internal/app"
	"github.com/spasontis/keyer/internal/platform"
)

const usage = `keyer — key-bound session vaults

  keyer check [--no-touch] [--key <label>]   read-only checks, nothing written to the key
  keyer key add <label> [--pin]              resident FIDO2 credential on the inserted key;
                                             refused if the key already holds one
  keyer phrase new                           issue the recovery phrase: shown once, typed back
                                             from the paper; nothing is stored
  keyer init <place> [<key label>] [--pin]   create a vault: key slot and the recovery phrase
                                             slot; the phrase from keyer phrase new is typed in
  keyer enroll <place> <key label> [--phrase]
                                             create a vault or add a slot for a second key
  keyer slot add <place> <label> [--phrase]  add a key slot
  keyer slot remove <place> <label> [--phrase]
                                             remove a slot
  keyer open <place> [--pin|--phrase] [--if-closed]
                                             open a vault by key touch; --if-closed: an open
                                             vault is success without a key request
  keyer close [all|<place>]                  stop clients and services, close vaults, SSH, lock screen;
                                             a place also closes open places of a higher level
  keyer run <client> [args]                  start a client from an open vault
  keyer run <place>/<client> [args]          open the place if closed, then start the client
  keyer gpg public [--pin|--phrase] [--generation <n>] [--key <label>]
                                             derived OpenPGP public key to stdout; the key
                                             touched answers, --key takes only that key
  keyer gpg open [<place>] [--pin|--phrase] [--generation <n>] [--key <label>]
                                             derived secret key to a gpg-agent inside the open
                                             place, or without a place in the runtime directory
                                             held in RAM (Linux); prints its GNUPGHOME
  keyer gpg close [<place>]                  stop that gpg-agent and remove its GnuPG home
  keyer watch                                key removal watcher, max_open and idle_close timers
  keyer status                               vault and watcher state
  keyer requests [--json]                    touch requests for the request panel, a line per
                                             change, until interrupted
  keyer askpass [<prompt>]                   SSH_ASKPASS for a FIDO key touch (also run as
                                             keyer-askpass): shows the request and its result
                                             in the request panel; refuses other questions
  keyer ssh [ssh args]                       ssh, repeated up to twice after a fingerprint miss
                                             or a touch timeout seen by keyer askpass (also run
                                             as keyer-ssh, for GIT_SSH_COMMAND, or as ssh);
                                             queued behind other key requests; with
                                             KEYER_SSH_NO_TOUCH=1 only over an open shared
                                             connection

Exit codes: 0 success (for open: the vault is open), 1 error or refusal,
2 invalid arguments; keyer ssh exits with the code of ssh.

Secrets are not accepted as arguments or environment variables: the phrase
is typed into the terminal or piped to stdin.
`

// errUsage is an argument error, exit code 2.
var errUsage = errors.New("invalid arguments")

func main() {
	// SIGHUP (terminal window closed) also cancels the command: without the
	// handler it would end the process without cleanup, and open would leave
	// the empty mount point at mode 0700.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	err := dispatch(ctx, app.New(platform.Current()), args(os.Args), os.Stderr)
	stop()
	var ee *app.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		// keyer ssh: the exit code of ssh, which printed its own error.
		os.Exit(ee.Code)
	case errors.Is(err, errUsage):
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	default:
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// args returns the command line. SSH_ASKPASS takes a program without
// arguments, so keyer run as keyer-askpass is keyer askpass; keyer-ssh is
// keyer ssh, for GIT_SSH_COMMAND without a subcommand word; a link named
// ssh in a directory ahead of the real ssh in PATH is keyer ssh too, for
// every ssh call of an agent.
func args(argv []string) []string {
	name := strings.TrimSuffix(filepath.Base(argv[0]), ".exe")
	switch name {
	case "keyer-askpass":
		return append([]string{"askpass"}, argv[1:]...)
	case "keyer-ssh", "ssh":
		return append([]string{"ssh"}, argv[1:]...)
	}
	return argv[1:]
}

// flags separates the allowed flags from positional arguments. A flag with
// a value is written as "--key label".
func flags(args []string, bools []string, values []string) (pos []string, b map[string]bool, v map[string]string, err error) {
	b, v = map[string]bool{}, map[string]string{}
	isIn := func(s string, list []string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		s := args[i]
		switch {
		case s == "--":
			return append(pos, args[i+1:]...), b, v, nil
		case isIn(s, bools):
			b[s] = true
		case isIn(s, values):
			if i+1 >= len(args) {
				return nil, nil, nil, fmt.Errorf("%w: %s requires a value", errUsage, s)
			}
			v[s] = args[i+1]
			i++
		case len(s) > 1 && s[0] == '-':
			return nil, nil, nil, fmt.Errorf("%w: unknown flag %s", errUsage, s)
		default:
			pos = append(pos, s)
		}
	}
	return pos, b, v, nil
}

func dispatch(ctx context.Context, a *app.App, args []string, stderr io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "check":
		pos, b, v, err := flags(rest, []string{"--no-touch"}, []string{"--key"})
		if err != nil || len(pos) != 0 {
			return errUsage
		}
		return a.Check(ctx, app.CheckOptions{Touch: !b["--no-touch"], Key: v["--key"]})
	case "key":
		if len(rest) < 1 || rest[0] != "add" {
			return errUsage
		}
		pos, b, _, err := flags(rest[1:], []string{"--pin"}, nil)
		if err != nil || len(pos) != 1 {
			return errUsage
		}
		return a.KeyAdd(ctx, pos[0], b["--pin"])
	case "gpg":
		return dispatchGPG(ctx, a, rest)
	case "phrase":
		if len(rest) != 1 || rest[0] != "new" {
			return errUsage
		}
		return a.PhraseNew()
	case "init":
		pos, b, _, err := flags(rest, []string{"--pin"}, nil)
		if err != nil || len(pos) < 1 || len(pos) > 2 {
			return errUsage
		}
		label := ""
		if len(pos) == 2 {
			label = pos[1]
		}
		return a.InitWith(ctx, pos[0], label, b["--pin"])
	case "enroll":
		pos, b, _, err := flags(rest, []string{"--phrase"}, nil)
		if err != nil || len(pos) < 1 || len(pos) > 2 {
			return errUsage
		}
		label := ""
		if len(pos) == 2 {
			label = pos[1]
		}
		return a.Enroll(ctx, pos[0], label, b["--phrase"])
	case "slot":
		if len(rest) < 1 {
			return errUsage
		}
		pos, b, _, err := flags(rest[1:], []string{"--phrase"}, nil)
		if err != nil || len(pos) != 2 {
			return errUsage
		}
		switch rest[0] {
		case "add":
			return a.SlotAdd(ctx, pos[0], pos[1], b["--phrase"])
		case "remove":
			return a.SlotRemove(ctx, pos[0], pos[1], b["--phrase"])
		}
		return errUsage
	case "open":
		pos, b, _, err := flags(rest, []string{"--pin", "--phrase", "--if-closed"}, nil)
		if err != nil || len(pos) != 1 {
			return errUsage
		}
		return a.Open(ctx, pos[0], app.OpenOptions{PIN: b["--pin"], Phrase: b["--phrase"], IfClosed: b["--if-closed"]})
	case "close":
		if len(rest) > 1 {
			return errUsage
		}
		target := ""
		if len(rest) == 1 {
			target = rest[0]
		}
		// Close is not interrupted by a signal: it is itself the response to a failure.
		return a.Close(context.WithoutCancel(ctx), target)
	case "run":
		if len(rest) < 1 {
			return errUsage
		}
		return a.Run(ctx, rest[0], rest[1:])
	case "watch":
		if len(rest) != 0 {
			return errUsage
		}
		return a.Watch(ctx)
	case "status":
		if len(rest) != 0 {
			return errUsage
		}
		return a.Status(ctx)
	case "requests":
		pos, b, _, err := flags(rest, []string{"--json"}, nil)
		if err != nil || len(pos) != 0 {
			return errUsage
		}
		return a.Requests(ctx, b["--json"])
	case "askpass":
		// The prompt comes from ssh as is: no flag parsing.
		if len(rest) > 1 {
			return errUsage
		}
		prompt := ""
		if len(rest) == 1 {
			prompt = rest[0]
		}
		return a.Askpass(ctx, prompt)
	case "ssh":
		// The arguments are those of ssh, passed as is: no flag parsing.
		return a.SSH(ctx, rest)
	case "help", "-h", "--help":
		fmt.Fprint(stderr, usage)
		return nil
	}
	return errUsage
}

// dispatchGPG parses keyer gpg public|open|close.
func dispatchGPG(ctx context.Context, a *app.App, rest []string) error {
	if len(rest) < 1 {
		return errUsage
	}
	pos, b, v, err := flags(rest[1:], []string{"--pin", "--phrase"}, []string{"--generation", "--key"})
	if err != nil {
		return errUsage
	}
	o := app.GPGOptions{PIN: b["--pin"], Phrase: b["--phrase"], Key: v["--key"]}
	if g, ok := v["--generation"]; ok {
		n, err := strconv.Atoi(g)
		if err != nil || n < 1 {
			return errUsage
		}
		o.Generation = n
	}
	switch rest[0] {
	case "public":
		if len(pos) != 0 {
			return errUsage
		}
		return a.GPGPublic(ctx, o)
	case "open":
		if len(pos) > 1 {
			return errUsage
		}
		return a.GPGOpen(ctx, strings.Join(pos, ""), o)
	case "close":
		if len(pos) > 1 || o != (app.GPGOptions{}) {
			return errUsage
		}
		// Like close: not interrupted by a signal.
		return a.GPGClose(context.WithoutCancel(ctx), strings.Join(pos, ""))
	}
	return errUsage
}
