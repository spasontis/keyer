# Keyer

Keyer unlocks encrypted session vaults with a touch on a FIDO2 hardware key
(hmac-secret extension) and locks them again when the key is removed.
Linux, macOS and Windows. Written in Go, no cgo.

## Supported devices

Any FIDO2 authenticator with the `hmac-secret` extension and user verification
(PIN or built-in fingerprint) is the target. Tested:

| Device | Firmware | Status |
|---|---|---|
| YubiKey C Bio — FIDO Edition | 5.8.0 | hmac-secret by touch verified on Linux |

The removal watcher matches USB vendor and product IDs from the settings file;
the built-in default list covers Yubico FIDO devices only.

## Repository scope

- Code only. No secrets, PINs, salts, machine paths or user settings.
- Settings (protected places, paths, vault labels) live in a file inside the vault.
- Built binaries for each OS are stored in the public part of each vault (`tools/`).
- English only. Cyrillic is rejected by the hooks in `.githooks/` and by CI.

## Commands (v0)

- `keyer check` — read-only checks: FIDO tools, inserted key, vault backend,
  watcher, memory locking (RLIMIT_MEMLOCK), swap encryption and hibernation
  (Linux, macOS), password after display sleep (macOS), mount point modes.
- `keyer key add <label> [--pin]` — create the resident FIDO2 credential of Keyer on
  the inserted key. Two touches: a probe that refuses a key which already
  holds one, then the creation. `--pin` asks for the PIN instead of the
  fingerprint in the probe; a failed fingerprint check prints that line.
  Every touch request is repeated up to twice after a fingerprint miss or
  a touch timeout, after a short pause: the key checks one finger per
  request, and the owner touches again without a rerun of the command.
  One credential per key, made once; another machine finds it on the key,
  `keys.json` only maps it to a label. Linux and macOS only.
- `keyer phrase new` — issue the recovery phrase: shown once, the screen is
  cleared, the phrase is typed back from the paper and its OpenPGP
  fingerprint shown. Nothing is stored; one phrase serves every vault and
  `keyer gpg --phrase`.
- `keyer init <place> [<label>] [--pin]` — create a vault: master key, a slot for the
  inserted key (touch), a slot for the recovery phrase (typed in before the
  touch), container.
- `keyer slot add|remove <place> <label>` — add or remove a key slot. For a
  second key: touch the enrolled key (or give `--phrase`), then leave only
  the new key inserted.
- `keyer enroll <place> <label>` — `init` with this key if the place does not
  exist, otherwise add a slot for it.
- `keyer open <place> [--pin|--phrase] [--if-closed]` — open a vault by
  touch; fallbacks are the PIN typed into the libfido2 tool or the recovery
  phrase. With `--if-closed` an open vault is success without a key request
  (for scripts). Without a terminal the touch prompt is also a desktop
  notification (Linux `notify-send`, macOS `osascript`).
- `keyer close [all|<place>]` — stop clients and services, close the vault,
  drop SSH sessions and agent keys, lock the screen. Places close by
  sensitivity level (`level` in the settings), highest first; closing one
  place also closes the open places with a higher level.
- `keyer run <client>` — start a client from an open vault after checking
  the vault label.
- `keyer run <place>/<client>` — open the place on demand if it is closed,
  then start the client; nothing starts if the open fails. Launcher
  examples: `contrib/linux/keyer-telegram.desktop`,
  `contrib/darwin/keyer-run-telegram.sh`.
- `keyer watch` — key removal watcher (user service); also closes a place
  after `max_open` minutes open or `idle_close` minutes of user input idle
  time from its settings.
- `keyer status` — vault and watcher state.
- `keyer gpg public [--pin|--phrase] [--generation <n>] [--key <label>]` —
  print the OpenPGP public key derived from the inserted key (touch) or from
  a recovery phrase. The same key and phrase give the same key everywhere;
  nothing is stored. Used as the recipients of a repository encrypted with
  `git-remote-gcrypt`. With several keys inserted every key is asked and
  the key touched answers; `--key` takes only the key of that label.
- `keyer gpg open <place> [--pin|--phrase] [--generation <n>] [--key <label>]` — give the
  derived secret key to a gpg-agent whose GnuPG home is inside the open
  place, and print that home for `GNUPGHOME`. Key removal and `keyer close`
  stop the agent and remove the home before the vault is unmounted.
- `keyer gpg open [--pin|--phrase] [--generation <n>]` (Linux) — the same
  without a place: the GnuPG home is in the runtime directory
  (`$XDG_RUNTIME_DIR/keyer/gpg`), the recipients file is
  `~/.config/keyer/gpg-recipients.asc`. Refused unless the runtime directory
  is on tmpfs or ramfs, swap is encrypted or in RAM and hibernation cannot
  write an image. A new machine decrypts a repository with the key alone,
  without creating a vault. Key removal and `keyer close all` stop the agent
  and remove the home.
- `keyer gpg close [<place>]` — stop that agent without closing the place.

`machine.json` may name places whose open also loads the OpenPGP key with
the same touch: `{"format": 1, "gpg_with_open": {"work": 1}}` (place and
generation). Only an open by a resident slot does it; a failure leaves the
place open and `keyer gpg open` works as before (`docs/design.md` §13.2).

Exit codes: 0 success (for `open`: the vault is open), 1 error or refusal,
2 invalid arguments.

Design, per-OS choices and the threat model: `docs/design.md`.
Manual verification steps with a real key: `docs/manual-checks.md`.
Examples with fictional values: `docs/settings.example.json`, `docs/keys.example.json`.

WARNING: unencrypted swap or an unencrypted system disk weakens protection:
pages of vault clients can reach the disk in plain text. `keyer check`
reports an error in that case.

WARNING: macOS has no removal events without cgo; a 1 s poll compares the
number of inserted keys. Swapping one listed key for another within one poll
interval is not detected.

## Build

Go 1.23 or newer (`github.com/ProtonMail/go-crypto` v1.5.2 requires it;
Go 1.22 also omits LC_UUID in macOS binaries, which current macOS refuses to
load).

    go build ./cmd/keyer
    GOOS=darwin GOARCH=arm64 go build ./cmd/keyer
    GOOS=windows GOARCH=amd64 go build ./cmd/keyer

## Install on macOS

Keyer handles the vault master key, and the libfido2 tools and GnuPG see
the secrets derived from it. Each of them is installed owned by root, so
that no process of the user can replace it, and Keyer is signed with the
hardened runtime, so that `DYLD_INSERT_LIBRARIES` cannot load code into it:

    sudo port install libfido2 gnupg2
    go build -o keyer ./cmd/keyer
    codesign -f -s - -o runtime keyer
    sudo install -d -o root -g wheel -m 0755 /opt/keyer/bin
    sudo install -o root -g wheel -m 0555 keyer /opt/keyer/bin/
    sudo ln -sf keyer /opt/keyer/bin/keyer-askpass
    sudo ln -sf keyer /opt/keyer/bin/keyer-ssh
    sudo ln -sf keyer /opt/keyer/bin/ssh

`keyer-askpass` is `SSH_ASKPASS` and `keyer-ssh` is `GIT_SSH_COMMAND` for a
coding agent: a fingerprint miss or a touch timeout in its `ssh` is
repeated on the same panel card (docs/design.md, request panel). A link
named `ssh` to `/opt/keyer/bin/keyer` in a directory ahead of the real
`ssh` in the agent's `PATH` does the same for its plain `ssh` calls.
`KEYER_SSH_NO_TOUCH=1` limits a call to an open shared connection: for
reads the agent makes on its own, no touch is asked.

The launchd agents go to `/Library/LaunchAgents`, owned by root
(`contrib/darwin/*.plist`). Call Keyer by its full path in launchers and
scripts: a name looked up in `PATH` resolves through shell startup files
the user's processes can change. `keyer check` reports each of these:
`keyer program`, `libfido2 tools`, `GnuPG`. Homebrew installs into a
prefix owned by the user and is refused for the tools.

## Development

    git config core.hooksPath .githooks

Before each commit: `gofmt -l .` is empty, `go vet ./...` and `go build ./...`
pass for linux, darwin, windows × amd64, arm64, `go test -race ./...` passes.

## Status

Core, commands and platform parts (vault, watcher, processes, screen lock,
memory hardening, socket peer check) are written for all three OS. Build and
`go vet` pass for three OS and two architectures; `go test -race ./...` and the
close sandbox run on Linux with fake key, vault and screen. OS calls on macOS
and Windows have not been run yet. On Windows no credential is created on the
key: credentials are created on Linux or macOS. The resident credential, the
OpenPGP derivation and the gpg-agent step are verified with fake keys and the
real GnuPG; the steps on a real key are in `docs/manual-checks.md`.

## License

MIT
