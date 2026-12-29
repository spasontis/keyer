# Keyer — design

Keyer binds session vaults to a FIDO2 hardware key with the `hmac-secret`
extension. Any authenticator that supports `hmac-secret` and user
verification fits the design; the tested device is a YubiKey C Bio — FIDO
Edition. Keys are recognized by the USB vendor and product IDs of the device
list in `keys.json`; the built-in default list holds the Yubico FIDO IDs
(§5.1).

Guarantee: removing the key closes this machine from the moment of removal.
Server-side sessions and data copied earlier are not closed. Root and malware
installed before the vault was opened are out of the threat model: such a
process can replace the watcher or read memory.

## 1. Decisions

| Question | Decision |
|---|---|
| hmac-secret | Hybrid without cgo: Linux and macOS use the libfido2 tools `fido2-cred` and `fido2-assert` over pipes; Windows calls `webauthn.dll` through `syscall` |
| Salt | PRF form everywhere: `SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input)`; identical output on all three OSes and in a browser |
| Session vault | Linux — gocryptfs (FUSE, no root); macOS — encrypted `hdiutil` sparsebundle; Windows — cppcryptfs (gocryptfs format) |
| Vault key | One random master key per vault; each hardware key and the recovery phrase wrap it in a separate slot (HKDF-SHA256, AES-256-GCM) |
| Watcher | Linux — netlink uevent and sysfs polling; macOS — `ioreg` polling; Windows — `CM_Register_Notification` and SetupAPI polling. Watchdog in the process and in the OS service manager |
| Close | Clients → services → vault for each sensitivity level, highest first → SSH → screen; a failed step does not stop the following ones |
| Journal | JSON lines outside the vault, written with `fsync` before the key is queried, SHA-256 hash chain, no secrets |
| Credential | One resident credential per hardware key, made once by `keyer key add`; a machine needs no file to use it (§2.3) |
| OpenPGP key | Derived from the hmac-secret output or the recovery phrase, never stored; given to a gpg-agent inside an open vault and stopped by the close sequence (§13) |
| Dependencies | `golang.org/x/sys` and `golang.org/x/term`; `github.com/ProtonMail/go-crypto` v1.5.2 (with `cloudflare/circl` v1.6.3 and `golang.org/x/crypto` v0.41.0) for the OpenPGP key only. Go 1.23 or newer |

## 2. Obtaining hmac-secret

### 2.1. Options

| Option | Linux | macOS | Windows | Builds and tests on the development machine |
|---|---|---|---|---|
| go-libfido2 (cgo) | yes | yes | yes | Linux only, after installing `libfido2-dev`; no cross-compilation |
| Pure Go CTAPHID | hidraw, no cgo | IOHIDManager — cgo or loading the framework without cgo | direct HID access to FIDO is blocked without administrator rights | Linux; requires an own PIN/UV protocol implementation (ECDH P-256, salt encryption) |
| libfido2 tools | `fido2-assert` from the distribution package | `sudo port install libfido2` (MacPorts, owned by root, §2.5) | Yubico build, via `windows://hello` | yes: key operation is already verified with these tools |
| `webauthn.dll` through `syscall` | — | — | yes, `golang.org/x/sys/windows` | compiles with `GOOS=windows`; tested on Windows |

### 2.2. Choice: hybrid

- **Linux and macOS** — libfido2 tools. The input goes to `fido2-assert`
  stdin, the output is read from stdout; no files or arguments carry secrets.
  The key was verified with exactly these tools: an assertion requires a
  touch, `up=false` yields `FIDO_ERR_UP_REQUIRED`.
- **Windows** — direct call to `WebAuthNAuthenticatorGetAssertion`:
  `WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS` version 6, field
  `pHmacSecretSaltValues`, the raw-salt flag is not set. Per `webauthn.h`,
  without the flag Windows converts the input to the PRF form itself, giving
  the same output that Keyer computes on Linux. The Yubico build of
  `fido2-assert.exe` sets the raw-salt flag, so it is used only for
  cross-checking, not for opening.
- **Pure Go CTAPHID** — the next step for Linux and macOS, to remove the
  external tool. The `fido.Authenticator` interface allows replacing the
  backend without changes to the core.

### 2.3. Credential on the key

- One resident (discoverable) credential per hardware key: `hmac-secret`,
  `credProtect=uv-required`, RP ID `keyer:`, user name `keyer`, user ID —
  16 random bytes. Created once with `fido2-cred -M -h -r -v -c 3` on Linux or
  macOS (`keyer key add`). Windows does not create credentials, but reads
  them: `webauthn.dll` returns hmac-secret only for a resident credential
  (libfido2 `winhello.c:446`).
- The credential lives on the key: `fido2-assert -G -r` finds it by RP ID
  without a credential ID, so a new machine needs neither `keys.json` nor
  any registration. The response names the credential by its user ID (the
  fifth of six output lines per assertion; `-r` prints no credential ID), and
  vault slots are matched by user ID (§4.1).
- WARNING: a resident credential with the same RP ID and user ID replaces the
  earlier one on the key, and with it every vault slot and OpenPGP key
  derived from it, except through the phrase. `fido2-cred` has no exclude
  list. So the user ID is random, never fixed, and `keyer key add` first
  runs a probe assertion (`fido2-assert -G -r -h` with UV and a probe salt,
  output discarded): any answer refuses the command. With
  `credProtect=uv-required` the key reveals the credential only after user
  verification, so the probe costs a touch; credential management would
  need the PIN inside Keyer, which Keyer never takes.
- One Keyer credential per key: an assertion with more than one answer for
  `keyer:` is refused (`ErrManyCredentials`) rather than resolved. The
  hmac-secret output of a second assertion (`getNextAssertion`) is not
  relied on, and which credential comes first is up to the key.
- `keys.json` is optional. An entry `{"label", "rp_id", "resident": true,
  "user_id"}` maps the user ID to a label for messages and for `init` and
  `check` without a label. Entries with a `cred_id` are earlier
  non-resident credentials (`-M -h -c 3` without `-r`); their slots keep
  working, and a label that names one selects the earlier path. Example:
  `docs/keys.example.json`.
- The hmac-secret output depends on UV: the key returns different values for
  `uv=true` and `uv=false`. Keyer always requires UV (`-t uv=true -t up=true`;
  on Windows `WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED`).
- Keyer neither accepts nor stores the PIN. With fingerprints blocked,
  `keyer open --pin` runs `fido2-assert -v`, and the PIN is typed into the
  terminal directly to that tool. On Windows the system dialog asks for the
  PIN.
- Several keys inserted: every key is asked at once (`fanOut`,
  `internal/fido/fanout.go`), and the key the owner touches answers; there
  is no first key and no choice of port. Earlier the keys were asked in
  turn, so only the first in the device list blinked: a touch on another
  key was lost until the first timed out (seen on 2026-12-29 with two keys,
  where the first in the list was not the one meant for the OpenPGP key).
  - The request is decided by the first answer the request accepts or by a
    fingerprint miss or a denial on a key: the owner acted on that key, so
    the retry (`retryTouch`) asks every key again. Any other error belongs
    to its key alone (no credential, an answer of a key not enrolled for
    the request, busy, unsupported hmac-secret, blocked fingerprint) and
    the other keys are still waited for. Without an answer the most telling
    error is returned: an error of the key itself, then a timeout, "not
    enrolled here", "no credential", busy, "no key".
  - The tools of the other keys are killed once the request is decided, and
    the request returns only after all of them ended; an output that came
    after the decision is wiped unused. A killed tool sends no CTAPHID
    cancel (only the process holding the channel can), so the other key may
    keep blinking until its own touch timeout and answer a request in that
    time with `FIDO_ERR_CHANNEL_BUSY` (`ErrBusy`), which skips that key.
    A touch on it then does nothing.
  - What decides which key answers: for `open`, any key with a slot in the
    header (the user ID in the answer); for `gpg public` and `gpg open`, any
    key with a Keyer credential, or with `--key <label>` only the key of
    that label in `keys.json` (its user ID); for `init`, `slot add` and
    `check --key` with a label of a resident key, only that key.
  - With `--pin` the keys are still asked in turn: the libfido2 tool reads
    the PIN from the terminal, and two tools would read it at once. The
    prompt of the tool names the device; a key without the credential is
    skipped, as before.
  - Each key asked holds its own locked buffers (§8): 68 KiB of locked
    memory per inserted key during a request.
  - `keyer key add` still requires one key inserted: it writes to the key,
    and the probe before it must reach the key that gets the credential.
  - `keyer slot add` with the enrolled and the new key both inserted: the
    first touch (on the enrolled key) unwraps `M`, the second request
    accepts only a key without a slot in the header (and, for a label in
    `keys.json`, only its user ID), so the enrolled key stays inserted and
    places it opened stay open; removing it would close them (§5). Only
    when every key that answered is refused (a backend that answers with
    the key touched, such as the Windows dialog) or one key is inserted,
    slot add asks to leave only the new key inserted, as before.
  - SSH: the key of an `ssh` login is chosen by OpenSSH, not by Keyer. With
    two keys inserted OpenSSH selects the device by a touch (`sk_probe:
    selecting sk by touch`; a resident `verify-required` key is invisible
    to its silent probe) and then signs with the `IdentityFile` it is
    trying; when the touched key does not hold that identity, the signature
    fails and OpenSSH asks for a touch again for the next `IdentityFile`.
    `keyer askpass` tells a miss by the attempts counter of each device
    (`touchResult`), so a lower counter left on the other key by an earlier
    miss is not reported as a new one.

### 2.4. Verification

- Automated: the tool backend is tested with a fake `fido2-assert` in the
  test directory (output — HMAC of the salt with a test key); parsing of
  libfido2 output and errors (`FIDO_ERR_*`) is tested with a case table. The
  resident path: `-r` in the arguments, three input lines without a
  credential ID, six output lines with a 32-byte user ID, two assertions
  refused, an empty user ID refused.
- `webauthn_windows.go` passes `GOOS=windows go vet` and the build; the call
  itself is tested manually on Windows.
- Compatibility: the output for one key and one salt is identical on Linux,
  macOS and Windows (compared by the first 12 characters of the SHA-256 of the
  output; the output itself is not printed).

### 2.5. Programs that see secrets

- The libfido2 tools see the hmac-secret output; `gpg` reads the derived
  OpenPGP secret key from stdin and `gpg-agent` keeps it. A process of the
  same user that can overwrite one of them, a library it loads or a
  directory on the way captures every later secret, whatever the
  cryptography. So on macOS each of them passes `internal/toolcheck`: the
  program, every library it loads (all library load commands, recursively;
  `/usr/lib` and `/System/Library` are the sealed system volume) and every
  directory up to `/` are owned by root and not writable by group or
  others. Links are followed one hop at a time and each link with its
  directories passes the same test: the path Keyer runs is the path that
  was checked, not only its final target. A library through `@rpath`,
  `@loader_path` or `@executable_path` is refused. Linux already takes
  them from root-owned system directories.
- Only MacPorts (`sudo port install libfido2 gnupg2`) and, for GnuPG, GPG
  Suite are searched; both install as root. Homebrew installs into a prefix
  owned by the user and is not searched. `keyer check` names the directory
  or the reason.
- Not checked: ACL entries. A root-owned directory with an ACL that lets
  the user add files would pass; only root can set one.
- `gpg` gets the caller environment without `DYLD_*` and `LD_*`: neither
  `gpg` nor `gpg-agent` has the hardened runtime. The libfido2 tools get
  `LC_ALL=C` only; `hdiutil` and the other `/usr/bin` programs are platform
  binaries that ignore those variables.

## 3. Session vault

### 3.1. Interface

```go
type Vault interface {
    Name() string
    MountPoint() string
    State(ctx context.Context) (State, error)        // Closed, Open, Fail; Fail counts as Closed
    Create(ctx context.Context, password []byte) error
    Open(ctx context.Context, password []byte) error // password goes to the backend over a pipe
    Close(ctx context.Context, force bool) error
}
```

The backend password is derived from the master key (§4), passed through the
child process stdin and zeroed by the caller after `Open` and `Create`.

### 3.2. Backends

| OS | Backend | Privileges | Password | Close | Decision |
|---|---|---|---|---|---|
| Linux | gocryptfs | no root; package installation needs root once | stdin: with non-terminal stdin gocryptfs reads the password from it (`readpassword.Once`) | `fusermount3 -u`, then `fusermount3 -uz` | chosen |
| Linux | LUKS file, `cryptsetup` | root on every open, root helper | `--key-file=-` | `cryptsetup close` | rejected: root on every open |
| macOS | sparsebundle, `hdiutil` | no administrator, built into the system | `-stdinpass` | `hdiutil detach`, then `-force` | chosen |
| macOS | VeraCrypt + FUSE-T | installation needs administrator | `--stdin` | `--dismount`, `--force` | for containers on SSD, not for the session vault |
| Windows | cppcryptfs (gocryptfs format) | Dokany needs administrator at installation, opening needs no privileges | cppcryptfs control pipe | `cppcryptfsctl -u`, then `-f` | chosen conditionally (§11, item 2) |
| Windows | VeraCrypt | driver needs administrator | only the `/p` argument or a keyfile | `/dismount`, `/force` | fallback: keyfile from a named pipe, not verified |
| Windows | BitLocker VHDX | attaching a VHDX needs administrator | — | — | rejected: administrator on every open |

### 3.3. On-disk layout

| | Linux | macOS | Windows |
|---|---|---|---|
| Root | `$XDG_DATA_HOME/keyer/<place>/` | `~/Library/Application Support/keyer/<place>/` | `%LOCALAPPDATA%\keyer\<place>\` |
| Ciphertext | `cipher/` | `cipher.sparsebundle` | `cipher\` |
| Mount point | `mnt/` | `mnt/` | `mnt\` or a drive letter |
| Header | `keyer.json` | `keyer.json` | `keyer.json` |
| keys.json, machine.json | `$XDG_CONFIG_HOME/keyer/` | `~/Library/Application Support/keyer/` | `%LOCALAPPDATA%\keyer\` |
| Watcher socket | `$XDG_RUNTIME_DIR/keyer/` (without the variable — `$XDG_STATE_HOME/keyer/run/`) | `~/Library/Application Support/keyer/.run/` | `%LOCALAPPDATA%\keyer\.run\` |
| Journal | `$XDG_STATE_HOME/keyer/` | `~/Library/Logs/keyer/` | `%LOCALAPPDATA%\keyer\` |

On macOS and Windows the socket directory name starts with a dot: such a name
cannot be a place, and the path does not depend on `TMPDIR` or XDG
variables, so the launchd agent, the scheduled task and the terminal reach the
same socket.

### 3.4. Empty mount point

- A mount point owned by root with mode 0555 is not possible for gocryptfs:
  `fusermount3` requires user write access ("user has no write access to
  mountpoint"). The closed mount point is therefore kept at mode 0500, gets
  0700 before opening and 0500 again after closing.
- Client paths are links to subdirectories inside the mount point
  (`mnt/telegram/tdata`). With the vault closed the link dangles, its parent
  does not exist, and the client does not create an unprotected profile.
- Before starting a client, `keyer run <client>` checks that the mount point
  is a real mount of the expected type (Linux `/proc/self/mountinfo`, macOS
  `statfs`, Windows `GetVolumeInformation`) and that its root contains
  `.keyer-id` with the vault ID from the header. Otherwise the client is not
  started.
- The label is public (`hex(vault_id)`, also in `keyer.json`), so it does not
  prove that the mounted volume is the vault. The backend state does: on
  Linux the mount source is this `cipher/` and the type is gocryptfs; on
  macOS the image mounted at the mount point (`hdiutil info`) has this
  bundle's path and `image-encrypted` true, checked by `State` and again
  right after attach. Without it a same-user process could mount its own
  image there, or swap `cipher.sparsebundle` for an unencrypted one:
  `hdiutil attach -stdinpass` mounts an unencrypted image whatever the
  password (verified on macOS 26). Clients, `gpg open` and the settings
  would then use a volume the attacker reads.
- Not covered: an image encrypted with the attacker's own password put in
  place of the bundle. Telling it apart needs `M`, and an already open
  place is used without a touch. Such a process can read an open vault
  directly anyway (§12.3). Windows: `PointState` accepts any volume root at
  the mount point; binding it to this `cipher\` is open (§11).
- Spotlight is disabled for the mount point on macOS
  (`.metadata_never_index`, `-nobrowse` on attach).

### 3.5. On-demand open

Places are opened when a program needs them, not all up front.

- `keyer open <place> --if-closed` — the script form. A place in state OPEN
  whose `.keyer-id` matches the header is success without a key request,
  after the watcher registration (§5.3). Otherwise the normal open. A plain
  `keyer open` of an open place behaves the same; the flag fixes this as a
  contract for scripts.
- `keyer run <place>/<client> [args]` — opens the place as `keyer open
  <place> --if-closed` does (journal, watcher registration, timers §5.4),
  then checks the mount and the links (§3.4) and starts the client from the
  settings of that place. The settings are inside the vault, so a closed
  place cannot be searched for the client: the place is named. A failed or
  cancelled open starts nothing. `keyer run <client>` without a place
  searches the open vaults, as before. A place and a client name cannot
  contain `/`, so the form is unambiguous.
- Exit codes of all commands: 0 success (for `open`: the vault is open),
  1 error or refusal, 2 invalid arguments.
- Touch prompt: `Touch key (<place>)` on stderr, and a request in the
  request panel (§3.6). When stdin, stdout or stderr is not a terminal
  (desktop launcher, script, agent) and no panel shows the request, the
  prompt also goes to a notification: Linux — `notify-send` from the system directories
  (package libnotify-bin), none if absent, the key LED blinks anyway;
  macOS — `osascript -e 'display notification ...'`; Windows — none,
  `webauthn.dll` shows its own system dialog. The text is `<place>: touch
  the key`: no secrets, no settings data. The notification program gets 3 s;
  a failure is a WARNING and the open continues.
- `keyer run <place>/<client>` hardens its own process like `keyer open`
  (§8); a client started by it inherits `RLIMIT_CORE=0` on Linux and macOS.
- Launcher examples with placeholder paths: `contrib/linux/keyer-telegram.desktop`,
  `contrib/darwin/keyer-run-telegram.sh`.

### 3.6. Request panel

A touch request is visible outside the terminal that started it, with its
result: an agent waiting for a touch otherwise shows nothing but the key
LED, and `ssh` prints its touch prompt only to a terminal.

- **Bus.** The watcher keeps touch requests in memory (`internal/asks`):
  ID, subject (place or SSH host), source (`agent`, `terminal` or
  `process` with the working directory name), state. Operations on the
  watcher socket: `ask` registers a pending request and returns its ID and
  the number of connected panels, `ask-state` updates it, `follow` streams
  the pending requests and then every change. States: `pending`, `queued`
  (waiting for another key request to end, Key queue below), `miss`
  (fingerprint not recognized, the key waits again), and the final `ok`,
  `failed`, `timeout`, `pin` (fingerprint blocked or a PIN asked), `expired`
  (no update for 2 min: the requester was killed). At most 32 pending; a
  panel that falls 64 changes behind is dropped and reconnects. Texts are
  cut to 96 bytes of printable characters. Names only: no secrets, no
  settings data. The source is the requester's own word: any process of the
  user can write anything there.
- **Requesters.** `keyer open`, `keyer run` and `keyer gpg open` register
  the request before the key request and report each fingerprint miss and
  the result. Every other touch Keyer asks for — `keyer check`, `keyer
  init`, the probe and the creation of `keyer key add`, `keyer slot add` —
  gets a card of its own the same way, named by the place or `check`: the
  owner sees each touch on the panel, not only by the key LED. The key request is repeated up to twice after a fingerprint
  miss or a touch timeout, after a 0.7 s pause, on the same card; a PIN
  request is not repeated. A failure to reach the watcher drops the panel,
  not the open.
- **`keyer askpass`** (or the same binary named `keyer-askpass`) is
  `SSH_ASKPASS` for a FIDO key touch, set with `SSH_ASKPASS_REQUIRE=force`
  where no terminal is available (an agent). OpenSSH starts it with
  `SSH_ASKPASS_PROMPT=none` before the key request and ends it with SIGTERM
  once the key answered, whatever the answer (`readpass.c`, `notify_start`
  and `notify_complete`). The subject is the destination of the parent
  `ssh` (`kern.procargs2`, `/proc/<pid>/cmdline`), with `push` or `fetch`
  for git. The result is read after the answer: `fido2-token -I` gives the
  fingerprint attempts left (`uv retries`); a success restores the key
  maximum, a miss lowers it. Fewer than the highest count seen
  (`uv-retries.json` in the state directory) is a miss, 0 is `pin`, a wait
  of 25 s or more is `timeout`, anything else is `ok`. The key is not read
  before the answer: `ssh` starts its key request right after starting
  askpass, and a second request at that moment can make the key answer
  `ssh` with a busy error. Other questions (passphrase, host key, PIN) are
  refused with exit code 1, so `ssh` fails as it does without a terminal;
  a PIN question also goes to the panel as `pin`.
- **`keyer ssh`** (or the same binary named `keyer-ssh`, for
  `GIT_SSH_COMMAND`) runs `ssh` from `PATH` with its arguments as is and
  repeats it up to twice after a fingerprint miss or a touch timeout, after
  a 0.7 s pause: `ssh` does not repeat its key request, and askpass cannot,
  since the request belongs to `ssh`. The two talk through a state file in
  a fresh 0700 directory (`KEYER_SSH_STATE`, with the repeats left in
  `KEYER_SSH_REPEATS`): askpass writes the card ID and the result, and with
  repeats left a miss or a timeout leaves the card waiting instead of
  ending it. `ssh` is run again only when it exited with 255 and askpass
  saw a miss or a timeout in that run: authentication failed, so nothing
  ran on the server and `ssh` read nothing from standard input, which is
  passed as the same file to every run. The repeat reuses the card (blue
  again); a run that does not come (another key logged in, an interrupt)
  ends the card with `ok` or `failed`. Without askpass (a terminal, a
  reused `ControlPath` connection) there is no state and no repeat. The
  exit code is that of `ssh`. The `PATH` lookup skips Keyer itself, so a
  link named `ssh` to Keyer in a directory ahead of the real `ssh` makes
  every `ssh` call of an agent `keyer ssh`; a path that names Keyer itself
  is refused.
- **Key queue.** The key answers one request at a time: a second request
  while the first waits for a touch fails with a busy, `device not found`
  or `FIDO_ERR_RX` error, and two `ssh` runs to one host without a shared
  connection each ask for a touch. Every key request of Keyer (the whole
  repeat loop) and every `keyer ssh` run without a live shared connection
  first take one `flock` per user, `<run>/key.lock`, waiting up to 2 min.
  `keyer ssh` finds the connection with `ssh -G` (`controlpath`) and `ssh
  -S <path> -O check`, and looks again after the wait: the request ahead
  may have opened the connection to the same host, and then no touch is
  asked. It holds the lock until the key answered (askpass wrote a final
  result, a control socket newer than the run appeared, or 2 min passed),
  not for the session after. The lock is a convenience, not a guard: any
  process of the user can take or ignore it, and a lock that cannot be
  taken lets the request go on unqueued. Opens of one place also queue as
  a whole, `<run>/open-<place>.lock`, from the state check to the watcher
  registration, waiting up to 6 min: a second open (`keyer open`, `keyer
  run`) finds the place open after the first and asks no touch, instead of
  failing on the attached image and closing the vault the first mounted. A
  holder past the wait fails the open and leaves the vault as it is. A
  waiting request with a card
  sets it to `queued` and repeats that every 30 s; it turns `pending` when
  the lock is taken or the wait ends.
  A repeat of `keyer ssh` after a miss or a timeout queues again: the lock
  is let go when the key answers, and a repeat without it meets a request
  of another session at the key (`device not found`).
- **Reads without a touch.** `KEYER_SSH_NO_TOUCH=1` runs `ssh` only over a
  live shared connection, with `-o PubkeyAuthentication=no -o
  BatchMode=yes` ahead of the arguments, so a connection that closes in
  between fails instead of asking for a touch; without one `keyer ssh`
  exits with 255 and the key is not asked. For reads an agent makes on its
  own, such as a fetch before an answer.
- **Panel.** `keyer requests --json` prints the stream, a JSON object per
  line; without `--json`, a text line per change. A panel is a separate
  process reading that stream: the watcher holds secrets and stays free of
  graphics libraries. macOS: `contrib/darwin/panel/KeyerPanel.swift`, a
  card per request in the top right corner of the active screen
  (non-activating `NSPanel`, all spaces, no focus taken): blue while
  waiting, red on a miss or a failure, green for 2.5 s on success; a click
  hides a card. A failure hides after 4 s, `No touch in time` after 3 s,
  the PIN card after 20 s. A waiting card with no change hides after 70 s
  (longer than the 60 s touch wait), a miss after 15 s: the requester is
  gone, a killed command among them; the watcher would end it only after
  2 minutes. A queued card (Key queue above) is grey, `In queue: another
  key request goes first`, and hides after 45 s without a change; it turns
  blue when the key is free. Any later change shows a hidden card again. `Request gone` shows only on a visible card. It
  reconnects 2 s after the stream ends. Linux and Windows
  have no panel yet: the notification fallback stays.

## 4. Vault key

### 4.1. Derivation

1. `vault_id` — 16 random bytes; `M` — master key, 32 random bytes. Both are
   created by `keyer init`; `M` is never written to disk in plaintext.
2. Hardware key slot: `prf_input` — 32 random bytes per slot.
   - Salt sent to the key: `salt = SHA-256("WebAuthn PRF" ‖ 0x00 ‖ prf_input)`.
   - Output: `H = hmac-secret(cred_id, salt)`, 32 bytes.
   - `KEK = HKDF-SHA256(IKM=H, salt=vault_id, info="keyer/kek/v1" ‖ slot_id)`.
   - Resident slot (kind `fido2-rk`): `user_id` instead of `cred_id`, and one
     `prf_input` shared by all resident slots of the vault (32 random bytes,
     made with the first one; `Validate` refuses a header where they
     differ). The salt goes to the key before it is known which key answers,
     so one touch serves every resident slot: the user ID in the response
     picks the slot, AES-GCM confirms it. `H = hmac-secret(resident
     credential, salt)`; KEK as above — the kind in the AAD and the slot ID
     in the KEK keep it apart from a `fido2` slot.
   - Open tries the resident slots first (one touch), then the `fido2`
     slots one by one, as before.
3. Recovery phrase slot: the phrase is 128 random bits plus 12 check bits,
   7 groups of 4 Crockford Base32 characters, generated by Keyer, not chosen
   by a person. One phrase serves every vault and the phrase OpenPGP key:
   `keyer phrase new` issues it (shown once to a terminal, the screen and
   scrollback cleared, then typed back from the paper and compared) and
   stores nothing; `init` reads it before the first touch and never makes
   one. The KEK is bound to `vault_id` and `slot_id`, so the same phrase
   wraps `M` under a different KEK in each vault.
   `KEK = HKDF-SHA256(IKM=phrase, salt=vault_id, info="keyer/kek-phrase/v1" ‖ slot_id)`.
   No password stretching is needed: the entropy is 128 bits.
4. Wrapping: `AES-256-GCM(KEK, 12-byte nonce, M, AAD = canonical header without slots ‖ slot_id ‖ slot kind)`.
5. Backend password: `base64url(HKDF-SHA256(IKM=M, salt=vault_id, info="keyer/vault-password/v1"))`, 43 characters.
6. Header MAC: `HMAC-SHA256(HKDF(M, info="keyer/header-mac/v1"), canonical header)`.
   Replacing, adding or removing a slot is detected on the next open.

HKDF (RFC 5869), HMAC-SHA256 and SHA-256 are implemented in `internal/keyslot`
(`hkdf.go`, `sha256.go`) with their state in locked memory: `crypto/hmac` and
`crypto/sha256` keep the key and the input in internal heap buffers without
zeroing (§8). Tested with RFC 5869, RFC 4231 and FIPS 180-4 vectors and
against `crypto/hmac` and `crypto/sha256`. AES-256-GCM comes from
`crypto/aes` and `crypto/cipher`; the key schedule is zeroed after every wrap
and unwrap (§8).

### 4.2. Two hardware keys and a phrase

- Each key has its own slot with the same `M`; either key opens the vault.
- `keyer slot add` unwraps `M` with a touch of an already enrolled key, then
  wraps it with a touch of the new one; both may stay inserted (§2.3). Removing a slot does not change `M`: an
  old header copy in backups still opens with the removed key, its
  fingerprint or PIN. If `M` leaks, the vault is recreated.
- Losing the header loses the vault. A copy of `keyer.json` is kept off the
  machine.

### 4.3. Public part

Only `keyer.json` is stored unencrypted:

```json
{
  "format": 1,
  "vault_id": "base64",
  "backend": "gocryptfs",
  "slots": [
    {"id": "hex8", "kind": "fido2", "label": "key-1", "rp_id": "keyer:",
     "cred_id": "base64", "prf_input": "base64",
     "nonce": "base64", "wrapped": "base64"},
    {"id": "hex8", "kind": "fido2-rk", "label": "key-2", "rp_id": "keyer:",
     "user_id": "base64", "prf_input": "base64",
     "nonce": "base64", "wrapped": "base64"},
    {"id": "hex8", "kind": "phrase", "label": "recovery",
     "nonce": "base64", "wrapped": "base64"}
  ],
  "mac": "base64"
}
```

`format` stays 1 with the `fido2-rk` kind: the format is part of every slot
AAD, so raising it would make every existing slot, the phrase slot among
them, impossible to unwrap. A header written before resident slots existed
opens unchanged (`internal/keyslot/testdata/header-format1.json`, written by
commit b838950). WARNING: a Keyer binary older than resident slots refuses a
header with a `fido2-rk` slot ("unknown field user_id") — a refusal, not a
wrong open; the copies in `tools/` are updated together with the first
resident slot.

Next to it, on the unencrypted part of a removable medium: `tools/` (Keyer for
three OSes), `SHA256SUMS` signed with `ssh-keygen -Y sign` using a FIDO key,
and short opening instructions. Not stored unencrypted: settings, passwords,
PIN, phrase, hmac-secret output, `M`.

Unencrypted on the machine, besides `keyer.json`:

- `cipher/` with `gocryptfs.conf` (on macOS — `cipher.sparsebundle`): the
  number of files and directories, their sizes rounded to the block and
  modification times are visible;
- `keys.json` (optional) — key labels, `cred_id` or `user_id`, the device
  list (USB IDs);
- `machine.json` (optional) — settings of this machine that must work with
  no place open: `{"format": 1, "ssh": {"control_dir": "<absolute path>"},
  "gpg_with_open": {"<place>": <generation>}}`. `gpg_with_open` is read
  before the touch (§13.2): the salt goes to the key before the vault is
  mounted, so it cannot live in the settings inside the vault.
  The sockets in that directory close with every close of everything (key
  removed, poll failing, `keyer close all`, watcher start), whether or not a
  place is open; a place close does not touch them. An unreadable or invalid
  file leaves the close unconfirmed and the watcher retries. Not carried to
  other machines;
- the journal (§7): time of every open, close and key removal, slot labels,
  place names, the first 8 characters of SHA-256 of `cred_id`, results of
  close steps. Service names from the settings and the output of their stop
  commands are not journaled: a service is recorded by its index in
  `settings.json` (`service-1`), an error by its exit code; `ControlPath`
  directories and sockets by index and the number of sockets left open;
- the OS service log (journald, macOS `log`) — the same `error:` lines as in
  the terminal.

Settings (clients, links, services, the `ControlPath` directory, the
sensitivity level and the timers) are stored inside the vault,
`mnt/.keyer/settings.json`. Example with placeholder paths:
`docs/settings.example.json`. Fields:

| Field | Meaning |
|---|---|
| `format` | 1 |
| `clients` | programs with profiles in the vault: `name`, `exec` (absolute path first), optional `match`, `links` |
| `services` | `name`, `stop` (argument array, no shell), `match` |
| `ssh.control_dir` | `ControlPath` directory; empty skips the socket step |
| `lock_first` | lock the screen as the first close step instead of the last |
| `level` | sensitivity level, integer 0–9, default 0; higher is more sensitive (§6.3) |
| `max_open` | minutes, 0–10080 (7 days), default 0 (off): the watcher closes the place after it has been open this long (§5.4) |
| `idle_close` | minutes, 0–10080, default 0 (off): the watcher closes the place after this much user input idle time (§5.4) | The device list is not a vault setting: it is
in `keys.json` (§5.1, `docs/keys.example.json`).

## 5. Removal watcher

### 5.1. Identification

- A key is present if a device whose USB vendor and product IDs are both in
  the device list is found. The list is `devices` in `keys.json` (outside
  the vault, so the watcher reads it while all vaults are closed):

      "devices": [{"vendor": "20a0", "product": "42b1", "name": "..."}]

  `vendor` and `product` are 4 hexadecimal digits, `name` is a display name
  only. The earlier form `"usb_ids": ["vvvv:pppp"]` is still read and merged
  with `devices`. An empty or missing list means the built-in default, never
  "any device": all Yubico PIDs with a FIDO interface, 0x0120, 0x0402,
  0x0403, 0x0406, 0x0407 (YubiKey 5 factory configuration — OTP+FIDO+CCID,
  0x0407). The PID changes when interfaces are enabled or disabled, so every
  PID the key can report goes into the list. A custom list replaces the
  default one.
- The same list limits the key backends: on Linux and macOS only listed
  devices from `fido2-token -L` are queried; on Windows `webauthn.dll`
  selects the authenticator itself, and the list limits the device count in
  `keyer check`. On Linux and macOS a key that opens a vault is therefore
  always one the watcher tracks. WARNING: on Windows the list does not
  restrict which authenticator answers an assertion; a key outside the list
  that holds the credential opens a vault, and its removal is not tracked.
  `keyer check` prints the list source and size (`device list: built-in
  default, USB IDs 5`). The udev rule of the second layer
  (`contrib/linux/70-keyer.rules`) holds its own copy of the list and is
  edited together with `keys.json`.
- Any removal event for such a device closes all vaults. Telling one key from
  another is not needed: the USB descriptor has no serial number.
- macOS, without events: polling counts listed devices (`IOUSBHostDevice`
  objects; interfaces are not counted). A lower count between polls triggers
  close, even if the second key is still inserted. WARNING: replacing a key
  with another listed key faster than the poll interval (1 s) is not
  detected.
- VID:PID spoofing requires custom hardware or root and is not mitigated: a
  silent query to the key is impossible, alwaysUv requires a fingerprint.

### 5.2. Per OS

| OS | Events | Poll every 1 s | Service |
|---|---|---|---|
| Linux | netlink `NETLINK_KOBJECT_UEVENT`, kernel group (no root to receive), `ACTION=remove`, `PRODUCT` from the USB ID list; only kernel messages count, lost events (`ENOBUFS`) — FAILED | `/sys/bus/usb/devices/*/idVendor`, `idProduct` | systemd user service, `Restart=always`, `WatchdogSec=10`, `TimeoutStopSec=120`, `ExecStopPost=keyer close all` |
| macOS | IOKit notifications require cgo — not in v0 | `ioreg -r -c IOUSBHostDevice -l`, parse `idVendor`, `idProduct`, compare the key count between polls | launchd agent, `KeepAlive`, `RunAtLoad`, `ExitTimeOut` 120 s |
| Windows | `CM_Register_Notification` for the HID and USB device interfaces, callback through `windows.NewCallback` | `CM_Get_Device_Interface_List` for the same classes | scheduled task at logon, restart on failure |

A udev rule on `remove` that starts a system close service is a second layer
on Linux, installed by root optionally.

### 5.3. FAILED counts as LOCKED

- A netlink socket or parse error closes all vaults. A poll error closes
  everything at once while a place is registered; with no place registered
  (only the `machine.json` sockets are at stake) it closes after 3 failed
  polls in a row (`PollErrors`, up to about 9 s with a 1 s interval and a
  2 s poll timeout). From the first failure the watcher is not armed and
  open is refused. The last known key state is
  kept across these failures, so a successful poll that sees no key, or
  fewer keys, closes at once. Reason: on macOS a single `ioreg` over 2 s
  (after sleep or under load) was taken for a removed key and locked the
  screen with the key in place.
- In-process watchdog: the main loop reports every second; no report for 5 s
  closes the vaults and exits with code 1.
- Linux: `WATCHDOG=1` is sent to `NOTIFY_SOCKET` after every completed poll,
  both when the key is removed and when the poll fails: the heartbeat reports
  a live loop, not the key. Otherwise the service would restart in a loop,
  and every restart would lock the screen and clear ssh-agent again. systemd
  kills a hung process and runs `ExecStopPost`.
- Linux, service: namespace isolation (`ProtectHome`, `PrivateTmp` and
  similar) and `NoNewPrivileges` are not set: the former hides FUSE mounts and
  client processes from the service, the latter breaks the setuid
  `fusermount3`.
- Watcher startup closes all open vaults: the state before startup is
  unknown, and opening requires a touch.
- While a close runs, the main loop is blocked; `WATCHDOG=1` heartbeats are
  sent by a separate goroutine for no longer than the close timeout (120 s)
  plus 5 s. A close that hangs longer is terminated by systemd, and
  `ExecStopPost` closes again.
- Close not confirmed (vault FAILED, places not read) — the watcher reports
  it in `keyer status` and, while no key is inserted, repeats the whole
  sequence: after 5 s, then with doubling intervals, at least once every
  60 s. A confirmed close with an error in another step (screen, SSH) is not
  repeated.
- `keyer open` refuses if the watcher is not responding or no key is
  inserted. If the vault opened but watcher registration failed, it is closed
  immediately.
- Registration passes the place root, `vault_id` and the timers (§5.4). The watcher compares the
  root with its own layout (after resolving links), the header `vault_id`
  and the OPEN state. Otherwise it refuses: the service and the session have
  different `XDG_DATA_HOME` or similar variables, and the watcher would not
  close this vault on key removal.

### 5.4. Timers: max_open and idle_close

- `keyer open` reads `max_open` and `idle_close` from the settings of the
  vault it opened and passes them with the registration (minutes, no other
  settings data). The registration also says whether this open mounted the
  vault: then the watcher records its own time as the open time. A repeated
  `keyer open` of a vault that is already open updates the timers and keeps
  the open time. Registrations are dropped when everything closes.
- Settings that cannot be read at open: the vault stays open (its settings
  are edited inside it), a WARNING is printed, the timers are off until the
  next open. Key removal and `keyer close` still close the vault. A missing
  `settings.json` means no timers, without a WARNING.
- The watcher checks the timers every 30 s: a timer fires up to 30 s late.
- `max_open`: the place has been registered at least this long.
- `idle_close`: the user input idle time and the time since the open are
  both at least `idle_close`; input before the open does not count.
- A due timer closes the place and every open place above its level
  (§6.3), the same as `keyer close <place>`: the SSH agent and the screen
  are not touched. A place already closed by `keyer close` is not closed
  again and causes no cascade. A close that is not confirmed keeps the
  registration, and the next check closes again.
- Idle time sources, no cgo, absolute tool paths:

  | OS | Source | Unit |
  |---|---|---|
  | Linux | `gdbus call --session --dest org.gnome.Mutter.IdleMonitor --object-path /org/gnome/Mutter/IdleMonitor/Core --method org.gnome.Mutter.IdleMonitor.GetIdletime`, reply `(uint64 N,)` | milliseconds |
  | macOS | `ioreg -r -d 1 -c IOHIDSystem`, property `HIDIdleTime` | nanoseconds |
  | Windows | `GetLastInputInfo` (user32) against `GetTickCount` (kernel32), 32-bit difference across the 49.7-day wrap | milliseconds |

  Linux without GNOME (no Mutter on the session bus) has no idle time. logind
  `IdleSinceHint` is not used: it follows `IdleHint`, which the session sets
  after the desktop idle delay, not on every input.
- No idle time (tool missing, call failed, output not parsed): `idle_close`
  does nothing. The watcher prints `WARNING: <place>: user idle time
  unavailable, idle_close is off` and journals `idle-unavailable` once per
  registration; `max_open` still works.

## 6. Close

### 6.1. Order

Places that close in one run (`keyer close all`, key removal, watcher start,
a cascade) are processed in groups of one level, highest level first, ties
by place name. Each group runs steps 1–4 for its places before the next group
starts. Steps 5 and 6 run once at the end; with `lock_first` in the settings
of any place in the plan the screen is locked once before the first group.

| Step | Linux | macOS | Windows |
|---|---|---|---|
| 1. Clients from the settings | processes of the current uid by `/proc/<pid>/exe`; signal through pidfd; SIGTERM, SIGKILL after 3 s | sysctl `kern.proc.uid` and `kern.procargs2`; SIGTERM, SIGKILL after 3 s | `CreateToolhelp32Snapshot`, `QueryFullProcessImageName`; `WM_CLOSE` to the process windows, `TerminateProcess` after 3 s |
| 2. Services (local servers that keep files in the vault) | stop command from the settings (argument array, no shell), then as step 1 | same | same |
| 3. Vault holders | `/proc/*/fd`, `/proc/*/cwd` of the current uid inside the mount point | `lsof -t +f -- <mount point>` | Restart Manager, `RmGetList` |
| 4a. GnuPG (an open vault with `.keyer/gpg`) | `gpgconf --homedir <mnt>/.keyer/gpg --kill all`, then the directory is removed | same | — (no GnuPG step) |
| 4. Vault | `fusermount3 -u`; if busy, step 3 and retry; then `-uz` | `hdiutil detach`; then `-force` | `cppcryptfsctl -u`; then `-f` |
| 5. SSH | `ssh -O exit -S <socket> x` for every socket in the `ControlPath` directories, 1 s each; a failed or hung exit removes the socket file (a master without its socket serves no new session); `ssh-add -D` | same | OpenSSH for Windows has no `ControlMaster`; `ssh-add -D` |
| 6. Screen | `loginctl lock-session <session>` for the graphical session of the uid, wait for `LockedHint=yes`; fallback — D-Bus `org.freedesktop.ScreenSaver.Lock` | `pmset displaysleepnow`, then `sysadminctl -screenLock status`: password after sleep disabled or delayed is a step error | `LockWorkStation` from the user session |

### 6.2. Rules

- Processes of other uids are not touched. Matching is by the full program
  path, not by name.
- A failed step is journaled with result `error`; the following steps run.
  The screen lock always runs.
- A vault that did not confirm close is in state FAILED; the watcher repeats
  the close (§5.3), `keyer run` refuses.
- Timeouts: clients and services of one level group share a 15 s timeout
  (estimate), 5 s per step. The vault gets its own 10 s for graceful close
  and holders, then 5 s each for forced close and verification, even if the
  shared timeout or the caller's deadline has expired. SSH and screen get
  5 s each, also outside the shared timeout. Upper bound of the sequence
  (`closer.MaxDuration`): 15 s per level group, 20 s per vault, 10 s for SSH
  and screen — one level: 45 s for one vault, 65 s for two, 85 s for three;
  three levels with one vault each: 115 s. WARNING: the watcher bounds one
  close at 120 s (§5.3); beyond it the client and service steps of the
  remaining groups are cut short, their vaults still get their own timeouts
  and holders are terminated.
- A closed vault also goes through the backend close: the empty mount point
  gets mode 0500 if an interrupted open left 0700. `keyer status` and
  `keyer check` print a WARNING when a closed mount point has another mode.
  SIGHUP, like SIGINT and SIGTERM, cancels the command with cleanup.
- Paths of `ssh`, `ssh-add`, `loginctl`, `fusermount3`, `hdiutil`, `gpg`,
  `gpgconf` are absolute, from platform defaults (macOS: `gpg` and
  `gpgconf` from the first of MacPorts, GPG Suite where `gpg`, `gpgconf`
  and `gpg-agent` are owned by root, §2.5); tests substitute their own.
- Step 4a runs before the first unmount attempt, within the vault's own
  10 s, so `closer.MaxDuration` is unchanged. The agent is stopped first,
  then the home is removed: the derived secret key leaves the agent memory
  and `private-keys-v1.d`, and no agent socket holds the mount. A failed
  `gpgconf` is a step error; the home is removed anyway.
- The GNOME keyring (Secret Service) stays unlocked; locking it is a separate
  step after verification.

### 6.3. Sensitivity levels

- `level` in the settings, 0–9, default 0. The level is a property of the
  place, read from its settings at close time.
- Close order: §6.1, higher levels first. An open vault whose level is
  unknown (state FAILED, settings not read) ranks above level 9 and closes
  first. A closed vault ranks last: it only goes through the backend close.
- Cascade: `keyer close <place>` and a timer of a place (§5.4) also close
  every open place with a strictly higher level, higher first. A place of
  unknown level is in every cascade. When the level of the place itself
  cannot be read (vault closed, settings not read), it counts as 0: more
  places close, not fewer. Places of the same level are not closed.
- Every place added by a cascade is journaled as `close-cascade` with the
  place name and the detail `cascade from <place>; <reason>`. Levels are
  settings data and are not journaled (§7).

## 7. Journal

- Path: Linux `$XDG_STATE_HOME/keyer/journal.log`; macOS
  `~/Library/Logs/keyer/journal.log`; Windows `%LOCALAPPDATA%\keyer\journal.log`.
  Outside the vault, mode 0600, opened for appending.
- The record of a key query is written and flushed with `fsync` before
  `fido2-assert` or `webauthn.dll` is called. If the write fails, the vault is
  not opened.
- Fields: time with time zone, event (`open-request`, `open-ok`, `open-fail`,
  `close-start`, `close-step`, `close-done`, `close-cascade`, `close-timer`
  (detail `max-open` or `idle-close`), `idle-unavailable`, `key-removed`,
  `watch-start`, `watchdog`, `gpg-request`, `gpg-open`, `gpg-close`), place,
  slot label (`resident` for a request to a resident credential before the
  key has answered), first 8 characters of SHA-256 of the credential ID or,
  for a resident credential, of the user ID, pid, result, `prev` — SHA-256 of
  the previous line. The `key add` probe is a `check-request`. OpenPGP
  fingerprints are not recorded. Which key answered: `open-ok` names the
  slot; `gpg-request` `ok` and `gpg-open` `ok` name the `keys.json` label
  of the key in `slot` (empty when `keys.json` does not name it) next to
  the user ID tag; a `gpg-request` with `--key` names the wanted label. An `open-request` whose touch also asks
  for the OpenPGP key (`gpg_with_open`, §13.2) has `detail: with-openpgp`.
- Every touch request the panel shows is a `touch-ask` line written by the
  watcher: request number, subject (place or SSH host), source (`agent`,
  `terminal` or `process` with the directory name), state (`pending`,
  `queued`, `miss` with the attempts left, `ok`, `failed`, `timeout`,
  `pin`, `expired`). A queue heartbeat with an unchanged state is not
  written. A write error does not stop the request.
- The journal contains no secrets, salts, hmac-secret output or paths inside
  the vault. It contains no settings data either: a service is `service-N`
  (numbered through the whole close plan), a stop error is an exit code
  without stderr, `ControlPath` directories are indices; levels and timer
  values are not recorded, places appear by name.
- WARNING: the journal is stored unencrypted and reveals the work schedule —
  the time of every open, close and key removal, place names and slot labels.
- The hash chain reveals retroactive edits but does not prevent them.

## 8. In-process secret protection

- A secret is a `secret.Buffer`: memory is locked (`mlock` on Linux and macOS,
  `VirtualLock` on Windows) and zeroed after use. Secrets are never converted
  to `string`.
- `Harden` verifies locking with a probe on all three OSes: Linux and macOS —
  `secret.MaxLocked` (128 KiB: `fido2-assert` input 4 KiB, output 64 KiB,
  phrase input, keys and hashes), Windows — 32 bytes (`webauthn.dll` buffers
  are small). A failure refuses work with secrets. After the probe, locking
  is mandatory: large buffers (`secret.NewLocked`) return an error when
  `mlock` fails instead of working unprotected. `keyer check` shows
  RLIMIT_MEMLOCK.
- `mlockall` is not used: `MCL_CURRENT` compares the whole virtual size of the
  process with RLIMIT_MEMLOCK (Go reserves hundreds of MB), and with the usual
  8 MiB limit it would always fail.
- Copies made by the standard library are handled as follows:
  - HMAC-SHA256 and HKDF are own implementations (`keyslot/sha256.go`,
    `hkdf.go`): the data block, message schedule, chaining value, ipad and
    opad live in a `secret.Buffer`. `crypto/hmac` would keep ipad and opad
    (reversible to the key), `crypto/sha256` an input shorter than a block
    (hmac-secret output, `M`, PRK).
  - AES-256-GCM with the KEK: `crypto/aes` keeps the key schedule on the heap
    (the first 8 words of the AES-256 schedule are the KEK itself),
    `crypto/cipher` keeps the table derived from H = E(KEK, 0). After every
    wrap and unwrap these objects are zeroed by walking them with `reflect`.
    If fewer than 240 bytes of the schedule were zeroed, or AES fails the
    FIPS-197 vector afterwards, this is an error and the slot is not opened.
    Verified on Go 1.22 layouts (amd64 with AES-NI, without AES-NI, 386) and
    Go 1.24.
  - Phrase input from the terminal is read byte by byte into a locked buffer
    of fixed capacity; `noEcho` disables echo (termios, Windows console mode).
    On Windows the console is read with `ReadFile` directly, bypassing the
    UTF-16 `ReadConsole` buffers of package `os`.
    `term.ReadPassword` is not used: it collects input in a growing slice,
    and arrays abandoned during growth keep the start of the phrase.
- OpenPGP key (§13): the HKDF seeds are `secret.Buffer`s, and the binary
  secret key goes into a locked buffer of fixed capacity and from there to
  the stdin pipe of `gpg --import` (no armor, no `string`). WARNING,
  residual: `go-crypto` and `circl` keep the private scalars and the
  serialized packets on the Go heap, unlocked and not zeroed; `Destroy`
  zeroes the scalars it can reach. The exposure is bounded by the life of
  the `keyer gpg` process, which runs `Harden` first (no core dumps, no
  `ptrace`).
- WARNING, residual: SHA-256 and AES round variables in registers and on the
  goroutine stack (the stack is not locked; values are overwritten, but
  zeroing is not guaranteed); copies inside `gocryptfs`, `hdiutil`,
  `cppcryptfs` and the libfido2 tools, which is their own memory; the phrase
  line before Enter is held by the OS terminal driver.
- Linux: `prctl(PR_SET_DUMPABLE, 0)` and `RLIMIT_CORE=0` — no core dumps and
  no `ptrace` by processes of the same uid. macOS: `RLIMIT_CORE=0`,
  `PT_DENY_ATTACH`. Windows: excluded from error reports with memory dumps
  (`WerAddExcludedApplication`).
- Secrets never go to arguments, environment variables, the clipboard or
  files: only to stdin and stdout pipes of child processes.
- Watcher socket: Linux and macOS — `$XDG_RUNTIME_DIR` or a 0700 directory,
  peer uid check (`SO_PEERCRED`, `LOCAL_PEERCRED`); Windows — AF_UNIX in
  `%LOCALAPPDATA%\keyer\.run` with checks of the directory owner and DACL and
  of the peer user (`SIO_AF_UNIX_GETPEERPID`).
- Windows: the process DACL leaves the user only query, wait, terminate and
  read-DACL rights — no memory read or write.
- libfido2 tool output is read from its pipe directly into a locked buffer,
  without the intermediate `io.Copy` buffer, which is not zeroed.
- Memory locking is reference-counted per page on all three OSes: unlocking
  one buffer does not unlock a neighboring buffer on the same page. The socket
  carries only commands and state, no secrets.

## 9. Packages and files

The core compiles on all OSes without build tags. Platform files implement
the core interfaces and are selected by file name suffix.

| Package | Core | Linux | macOS | Windows |
|---|---|---|---|---|
| `cmd/keyer` | `main.go` — command parsing | — | — | — |
| `internal/app` | `open.go`, `close.go`, `watch.go`, `run.go`, `init.go`, `slot.go`, `status.go`, `check.go`, `resident.go`, `gpg.go`, `touch.go`, `askpass.go`, `sshwrap.go` | `tty_unix.go`, `tty_linux.go` | `tty_unix.go`, `tty_darwin.go` | `tty_windows.go` |
| `internal/platform` | `platform.go` — interface set, `Auditor`, `MemoryHome` | `platform_linux.go`, `audit_linux.go`, `memhome_linux.go` | `platform_darwin.go`, `audit_darwin.go` | `platform_windows.go` |
| `internal/fido` | `fido.go` (`Authenticator`, errors), `prf.go`, `cli.go` (libfido2 tool backend), `fanout.go` (all inserted keys asked at once) | `default_linux.go` | `default_darwin.go` | `webauthn_windows.go`, `default_windows.go` |
| `internal/keyslot` | `header.go`, `hkdf.go`, `sha256.go`, `scrub.go`, `wrap.go`, `phrase.go` | — | — | — |
| `internal/vault` | `vault.go` (`Vault`, `State`, `.keyer-id` check), `vaulttest/fake.go` | `gocryptfs_linux.go`, `mount_linux.go` | `sparsebundle_darwin.go`, `mount_darwin.go` | `cppcryptfs_windows.go`, `mount_windows.go` |
| `internal/watch` | `watch.go` (loop, watchdog, timers, `Presence`), `idle.go` (`IdleSource`, gdbus and ioreg sources, parsers) | `presence_linux.go`, `notify_linux.go` | `presence_darwin.go` | `presence_windows.go`, `idle_windows.go` |
| `internal/closer` | `close.go` (order, timeouts), `ssh.go`, `gpg.go`, interfaces `Procs`, `Locker` | `procs_linux.go`, `lock_linux.go` | `procs_darwin.go`, `lock_darwin.go` | `procs_windows.go`, `lock_windows.go`, `rm_windows.go` |
| `internal/journal` | `journal.go` | — | — | — |
| `internal/openpgpkey` | `openpgpkey.go` (derivation, recipients file) | — | — | — |
| `internal/toolcheck` | `toolcheck.go` (package doc) | — | `toolcheck_darwin.go` (root ownership of a program, its libraries and directories) | — |
| `internal/config` | `settings.go`, `paths.go` (interface) | `paths_linux.go` | `paths_darwin.go` | `paths_windows.go` |
| `internal/asks` | `asks.go` (touch requests of the panel) | — | — | — |
| `internal/procargs` | `procargs.go` (parsers) | `procargs_linux.go` | `procargs_darwin.go` | `procargs_other.go` |
| `internal/ipc` | `ipc.go` (protocol) | `peer_linux.go` | `peer_darwin.go` | `peer_windows.go` |
| `internal/secret` | `secret.go` (`Buffer`, `Wipe`) | `mlock_linux.go`, `harden_linux.go` | `mlock_darwin.go`, `harden_darwin.go` | `mlock_windows.go`, `harden_windows.go` |
| `contrib` | — | `keyer-watch.service`, `70-keyer.rules`, `keyer-telegram.desktop` | `keyer.watch.plist`, `keyer-run-telegram.sh`, `keyer.panel.plist`, `panel/KeyerPanel.swift` | `keyer-watch.xml` |

## 10. Tests

| What | How | Where |
|---|---|---|
| Core on three OSes | `go vet ./...` and `go build ./...` with `GOOS=linux`, `darwin`, `windows` | development machine |
| Unit tests | `go test -race ./...` | development machine |
| Cryptography | RFC 5869 vectors; wrap and unwrap; wrong key, modified header, foreign `vault_id` are refused | development machine |
| Header and phrase parsing | `go test -fuzz` | development machine |
| libfido2 tool backend | fake `fido2-assert` in `t.TempDir()`, also with `-r` | development machine |
| Resident credential | `key add` probe refuses a second credential; open, slot add and check without `keys.json`; two credentials on a key refused; a format-1 header from before resident slots still opens | development machine |
| OpenPGP key | guard: fixed inputs give pinned fingerprints and a pinned SHA-256 of the public key; inputs, sources and generations give different keys; the real `gpg` imports the key with the same fingerprints and decrypts; `gpg open` with a fake and with the real GnuPG; the close step stops the agent before the unmount | development machine |
| Device list | default list for an empty `keys.json`; custom list with another vendor in the watcher, the key backends and `keyer check`; invalid entries refused | development machine |
| FAILED counts as LOCKED | fake `Presence` that fails and hangs: close is called; a failed journal write means no open | development machine |
| Close | `sleep` processes from a temp directory; fake `ssh`, `ssh-add`, `loginctl`, `fusermount3` log their calls to a file | development machine |
| On-demand open | `open --if-closed` on open and closed places; `run <place>/<client>` opens, then starts a fake client; a failed or cancelled open starts nothing; the notification only without a terminal, a failed one does not block | development machine |
| Levels and timers | settings bounds; level groups in order; cascade selection; `max_open` and `idle_close` with a fake clock and a fake idle source; idle output parsers for all three OSes | development machine |
| gocryptfs | test with the `integration` tag, skipped without `gocryptfs` | after installing the package |
| Vulnerabilities | `govulncheck ./...` | development machine |
| Key, macOS, Windows | §11, `docs/manual-checks.md` | manual |

WARNING: tests never access real keys, client profiles, service sockets, the
SSH agent or the screen session. Test constructors refuse paths outside
`t.TempDir()`.

## 11. Open items: on-device checks

1. Windows: `webauthn.dll` returns hmac-secret in PRF form for a non-resident
   credential created on Linux, with RP ID `keyer:`, from an ordinary
   program. The minimum API version comes from `WebAuthNGetApiVersionNumber`.
2. Windows, vault: cppcryptfs verifies the signature of the control pipe peer
   if it is signed itself; an unsigned Keyer may be refused. Fallback —
   VeraCrypt with a keyfile from a named pipe. If neither works, the vault
   cannot be opened on Windows.
3. macOS: `pmset displaysleepnow` locks the screen only with the "Require
   password immediately" setting; `hdiutil -stdinpass` does not store the
   password in the keychain.
4. PIN as a fallback with blocked fingerprints: during key verification,
   `fido2-assert` with a PIN returned `FIDO_ERR_PIN_INVALID` for a correct
   PIN.
5. Locking the screen as the last step leaves it unlocked while clients are
   closed (up to 15 s, estimate). Locking it first closes this window and does
   not interfere with the other steps.
6. A client that starts a service on demand does not start it while the vault
   is closed — to be checked on a copy, not on the real socket.
7. Resident credential on the YubiKey C Bio 5.8.0: `fido2-cred -r` with
   `-c 3`; `fido2-assert -G -r -h` prints six lines per assertion with the
   user ID fifth; the probe with UV answers for an existing credential and
   returns `FIDO_ERR_NO_CREDENTIALS` for a key without one;
   `credProtect=uv-required` hides the credential from `-r` without UV.
   `docs/manual-checks.md` §1.2, §1.9.
8. Windows: an empty allow list returns the resident credential with its
   user ID and hmac-secret in PRF form, identical to Linux.
9. The derived OpenPGP fingerprints match on Linux and macOS for the same key
   and phrase (§1.9, §2.6), and `git-remote-gcrypt` pushes and clones with
   `GNUPGHOME` from `keyer gpg open`.
10. Windows: `PointState` counts any volume root at the mount point as open;
    the volume must be bound to this `cipher\` (the supervised cppcryptfs
    instance lists its mounts) the way Linux checks the mount source and
    macOS the image path and encryption (§3.4).
11. Two salts in one assertion (`gpg_with_open`, §13.2): `fido2-assert -G -r
    -h` takes a 64-byte salt and prints a 64-byte output whose first half
    equals the output for the first salt alone; webauthn.dll fills
    `pbSecond`. `docs/manual-checks.md` §2.6 step 3.
12. Two keys inserted (§2.3): both keys blink for one request, a touch on
    the second key in the device list answers, the other key stops
    blinking at the latest at its own timeout, and a request right after
    the decision is not refused because of the other key (`ErrBusy` skips
    it). `docs/manual-checks.md` §2.8.

## 12. Security

### 12.1. Threat model

| Adversary | Has | Expected outcome |
|---|---|---|
| Took a powered-off machine or disk | disk, no key and no phrase | no vault plaintext; `M` cannot be unwrapped from `keyer.json` |
| Came to the machine after key removal | session, screen, no key | screen locked, vaults unmounted, `ControlPath` sockets closed, SSH agent empty |
| Process of the same user started after open | user privileges | no core dump or `ptrace` of Keyer (Linux, macOS), no process memory access (Windows DACL); the watcher socket checks the uid |
| Holds the key, without fingerprint or PIN | key | hmac-secret is not returned without touch and user verification (alwaysUv) |
| Process of the same user while the key is inserted and `keyer gpg open` has run | user privileges, the GnuPG home path | WARNING: can use and export the derived secret key through its gpg-agent (`gpg --export-secret-keys` asks nothing); the leak lasts beyond removal. Removal stops the agent; a key that leaked is replaced by a new generation (§13) |
| Program that sends its own assertion for RP ID `keyer:` and gets a touch | user privileges, a touch obtained under a pretext | WARNING: with the salt of a slot or of the OpenPGP key it obtains the same output as Keyer. The salts are public (`keyer.json`, this document); only the touch and the fingerprint stand in the way. Touch only when Keyer itself asked |
| Coding agent running shell commands as the user (Claude Code and the like) | user privileges, the request panel, a touch the user gives out of habit | the same as the row above, plus writes to the key (`fido2-cred`, `ykman fido`, `keyer key add`) that can replace the `keyer:` credential. Outside Keyer: a pre-command hook of the agent refuses `fido2-cred`, `fido2-assert`, `fido2-token` other than `-L`/`-I`, `ykman` other than `list`/`info`, `keyer key|init|enroll|slot|phrase|gpg public`, `ssh-keygen -K` and `-t *-sk`; the user runs these. Rule for the user: the LED blinks and the request panel shows no card — do not touch. The hook stops mistakes, not an agent that hides the command |

Out of scope: root and malware installed before the vault was opened (can
replace the watcher or read memory); server-side sessions and anything copied
from the vault earlier; VID:PID spoofing with custom hardware; cold boot with
RAM extraction.

### 12.2. Mitigated

- Key removed — everything is closed: on an event (Linux, Windows) or by
  polling every 1 s; on macOS also when the key count decreases (§5.1).
- FAILED counts as LOCKED: poll, event and journal errors, watchdog,
  unconfirmed close with retries (§5.3), memory locking failure, AES schedule
  zeroing failure, unparsed `sysadminctl` response (a failed screen step, not
  success).
- The vault is closed within its own timeout, however long clients and
  services take (§6.2); systemd does not kill the watcher in the middle of a
  close (§5.3).
- The watcher registers only a vault it can see itself (§5.3).
- A foreign or unencrypted volume at the mount point is FAILED, not open:
  Linux checks the mount source, macOS the image path, `image-encrypted`,
  exactly one image at the mount point and its partition as the device
  statfs sees there, so a second mount on top is FAILED too (§3.4).
- Programs that see secrets are owned by root with their libraries and
  directories (§2.5); on macOS Keyer itself is installed owned by root under
  `/opt/keyer/bin`, signed with the hardened runtime (dyld ignores `DYLD_*`,
  verified), and its launchd agents are in `/Library/LaunchAgents`; `keyer
  check` reports all three (README, "Install on macOS").
- In-process secrets: locked, zeroed, never passed through standard library
  buffers that are not zeroed (§8).
- Empty mount point at mode 0500, also after an interrupted open (§6.2).
- The journal outside the vault does not reveal settings (§7).

### 12.3. Residual risks

`keyer check` verifies the environment and reports an error when a threat
model assumption does not hold.

- Unencrypted swap. Locked Keyer buffers are not swapped out, but pages of
  vault clients (Telegram, browser) with plaintext are, and the swap slot on
  disk is not wiped after the process exits. A lost disk is then not useless.
  `keyer check`: Linux — `/proc/swaps` and the sysfs block device chain down
  to `dm-crypt` (`CRYPT-` in `dm/uuid`), zram counts as RAM; macOS —
  `vm.swapusage`; Windows — not checked. Mitigation: swap on `dm-crypt` (on
  Linux — a random key at boot or LUKS), zram, or no swap.
- Hibernation writes an image of all memory, including locked memory, to
  swap. `keyer check` (Linux): hibernation available per `/sys/power/state`
  and `/sys/power/disk` with unencrypted swap is an error.
- Unencrypted disk. `keyer.json`, `keys.json`, the journal and the ciphertext
  with visible sizes and times are stored unencrypted (§4.3). Client caches
  and temporary files outside the vault (if links do not cover all profile
  directories) are unprotected. Mitigation: full-disk encryption (LUKS,
  FileVault, BitLocker) as a second layer.
- Two keys inserted: both blink for one request (§2.3), and the one not
  touched may blink on after the request is decided, with no panel card.
  The rule "the LED blinks and the panel shows no card: do not touch"
  stays: a touch on it then gives nothing to anybody, the tool that asked
  it is gone. A program of the same user can ask both keys as it can ask
  one (row "Program that sends its own assertion", §12.1).
- Unlocked window between key removal and screen lock: up to 15 s for clients
  and services plus unmount, if the screen is locked last (`lock_first` in
  the settings closes this window).
- macOS: replacing a key with another listed key faster than the poll is not
  detected (§5.1); the password after display sleep must be required
  immediately — `keyer check` checks `sysadminctl -screenLock status`.
- Copies in registers and on the stack, in the memory of vault backends and
  libfido2 tools (§8).
- Linux: the GNOME keyring stays unlocked (§6.2).
- A process of the same user is limited, not stopped. It reads an open vault
  directly; it can post a request panel card for its own assertion (the
  socket accepts any process of the user, §3.6); it can stop the watcher
  with `SIGSTOP`, which also freezes the in-process watchdog, or with
  `launchctl bootout`, and nothing then closes on key removal; it can change
  shell startup files so that `keyer` typed in a terminal resolves to
  another program (launchers call the full path). What it cannot do is take
  `M`, the hmac-secret output or the OpenPGP key from a program that runs
  them, while Keyer, the tools and the launchd agents are owned by root
  (§2.5).
- OpenPGP key (§13): while it is in the agent, the secret key file in
  `<mnt>/.keyer/gpg/private-keys-v1.d` has no passphrase. It is encrypted at
  rest with the vault, removed by the close sequence, and replaced at the
  next `gpg open`; after a crash it stays inside the closed vault until then.
  `go-crypto` keeps key material on the heap (§8). With `gpg_with_open` the
  key is in the agent for the whole time the place is open, not from a
  separate `gpg open`; `machine.json` is writable by any process of the
  user, so such a process can turn this on for the next open. It gains no
  key it could not already use: the agent socket and the clone it decrypts
  are inside the same open vault.
- The derived keys depend on fixed parameters and on the serialization of
  `go-crypto`: a change of any parameter changes every key at once, the
  phrase key included, and data encrypted to the old keys can no longer be
  decrypted. The guard test pins the fingerprints; `go.sum` pins the
  library versions.
- A hardware key reset (FIDO reset) deletes the resident credential: every
  slot and OpenPGP key from it is lost; vaults open with the other key or the
  phrase, and the repositories need a new recipient list.
- The recovery phrase of the OpenPGP key is the one phrase from
  `keyer phrase new`, the same one every vault takes at `init` (§4.1, item 3).
  A lost paper loses the third recipient and the phrase slot of every vault
  at once; a found paper opens all of them, so it is kept away from both
  keys.

## 13. OpenPGP key from the hardware key

### 13.1. Derivation

- Input: `H = hmac-secret(resident credential, PRFSalt("keyer/openpgp/v1/gen-<n>"))`
  (32 bytes, generation `n` = 1 unless `--generation` says otherwise), or the
  16-byte entropy of a recovery phrase. The PRF input is shorter than a slot
  `prf_input` (32 bytes) and differs from the check input
  `keyer/check/v1` and the probe input `keyer/probe/v1`, so no slot salt can
  equal it.
- Seeds: `HKDF-SHA256(IKM, salt="keyer/openpgp/v1",
  info="keyer/openpgp-<key|phrase>/v1/gen-<n>/<primary|subkey>")`, 32 bytes
  each, in locked memory. The labels differ from the KEK labels and between
  key and phrase.
- Key: OpenPGP v4 (gpg 2.x does not read v6). Primary EdDSA on Ed25519
  (certify, sign) from the primary seed, subkey ECDH on Curve25519 (encrypt;
  KDF SHA-512, AES-256 as `go-crypto` sets them) from the subkey seed.
  Creation time 2026-01-01 00:00:00 UTC for both keys and the
  self-signatures, no expiry, user ID `keyer` (neutral: the public key names
  neither the person nor the machine), preferred hash SHA-256, preferred
  ciphers AES-256 and AES-128, no compression, no AEAD.
- Each seed is read through a reader that holds exactly that seed and fails
  on any further read: the keys do not depend on the order in which
  `go-crypto` draws randomness, and a version that draws more fails instead
  of producing other keys. The self-signatures get a generator that always
  fails: Ed25519 signatures are deterministic and the salt notation is off
  (`NonDeterministicSignaturesViaNotation=false`), so the whole public key is
  reproducible byte for byte.
- The legacy Ed25519 curve object of `go-crypto` is in an internal package;
  it is taken from the exported `packet.GetEdDSACurveFromAlgID`. `check`
  verifies algorithm, curves, v4 and both self-signatures after every
  derivation.
- Guard (`internal/openpgpkey`, `TestDerivedKeysPinned`): fixed inputs give
  pinned primary and subkey fingerprints and a pinned SHA-256 of the
  public key. A failing guard after a dependency update means the release
  would change every key: it is not released.

### 13.2. Commands

- `keyer gpg public [--pin|--phrase] [--generation <n>] [--key <label>]` —
  touch (or phrase), the armored public key to stdout, fingerprints and the
  key that answered to stderr. The recipients of a repository are the keys
  of both hardware keys and of the phrase, appended to one file. With two
  keys inserted, the key touched gives its key (§2.3); `--key` takes only
  the key of that `keys.json` label, so the public key of each hardware key
  is printed without removing the other. `--key` with `--phrase` is
  refused. `gpg open` takes the same `--key`.
- `keyer gpg open <place> [--pin|--phrase] [--generation <n>]` — the same
  gate as `open` (armed watcher, key inserted); the place must be open and
  carry its vault label. Then:
  1. GnuPG home `<mnt>/.keyer/gpg`, mode 0700; a home left by an earlier run
     is stopped and removed first. The home plus the longest agent socket
     name must stay under 104 bytes (`sun_path` on macOS), else refused.
  2. Touch, derivation.
  3. `<mnt>/.keyer/gpg-recipients.asc`, if present: every armored public key
     block is parsed; the derived fingerprint must be among them (otherwise
     refused: another key, generation or phrase), then the file is imported.
     Without it, a WARNING and only the derived key.
  4. The binary secret key from a locked buffer to the stdin of `gpg
     --homedir <home> --batch --no-tty --pinentry-mode error --import`;
     `gpg --list-secret-keys` must show the fingerprint.
  5. The home path to stdout, for `GNUPGHOME`.
  Any failure after step 1 stops the agent and removes the home.
- `keyer gpg open [--pin|--phrase] [--generation <n>]` — without a place
  (session home): the same gate, then the home is `<run>/gpg`
  (`$XDG_RUNTIME_DIR/keyer/gpg` on Linux) and the recipients file is
  `<config>/gpg-recipients.asc`. Before anything is derived, the run
  directory must be on tmpfs or ramfs (`statfs`), and the audit of
  `keyer check` (§12) must show no error for swap and hibernation: tmpfs
  pages can reach disk only through those. Any doubt refuses, and then only a home inside a vault is
  allowed. The platform part is optional (`platform.MemoryHome`): Linux
  has it; macOS and Windows have no RAM-backed runtime directory and
  refuse. Purpose: a new machine decrypts with the key alone, no vault and
  no recovery phrase needed.
- `keyer gpg close <place>` — stops the agent and removes the home; the place
  stays open.
- `gpg_with_open` in `machine.json` (`{"work": 1}`: place and generation) —
  `keyer open` of that place by a resident slot sends the OpenPGP salt of
  the generation as the second hmac-secret salt of the same assertion
  (CTAP 2.0 takes one or two; libfido2 a 32- or 64-byte salt, webauthn.dll
  `pbSecond`). One touch, one panel card. The `open-request` line carries
  `detail: with-openpgp`. After the mount, the watcher registration and
  `open-ok`, steps 1, 3 and 4 of `gpg open` run with the second output;
  `gpg-open` is journaled with the same detail. Any failure there is a
  WARNING and a `gpg-open` error: the place stays open, no agent is left,
  and `keyer gpg open` asks the key again. A place already open
  (`--if-closed`), an open by the phrase or by a credential ID slot sends
  one salt. A malformed `machine.json` is a WARNING, the open sends one
  salt. Reason: the OpenPGP key was asked within two minutes after 12 of
  12 opens in two weeks of use, a second touch each time.
- Close sequence: step 4a (§6.1) for every open vault with a GnuPG home,
  including key removal and the watcher start. So the key is in an agent
  only while the hardware key is inserted and the place is open. The
  session home is stopped and removed after the groups and before the SSH
  step, by every close except the close of one place (key removal, watcher
  start, `keyer close all`); `keyer gpg close` without a place removes it
  alone.

### 13.3. Why the agent home is inside the vault

`gpg --import` hands the key to gpg-agent, which writes it to
`private-keys-v1.d/<keygrip>.key` without a passphrase (an import with a
passphrase would need pinentry, which Keyer avoids). A home on an unencrypted
disk would leave the key there after a crash. Inside the vault the file is
encrypted at rest, goes away with the close step, and no file outside the
vault holds it. The gpg-agent ephemeral key store (`--ephemeral`) would keep
the key off disk entirely; its behavior with an import was not verified and
is an open item.

The session home (§13.2) keeps the same file on tmpfs instead: never on
disk while swap is encrypted or in RAM, gone with the close step, and gone
at the latest with the next boot after a crash.

### 13.4. Open items

1. On-device checks: §11, items 7–9.
2. Stopping the agent on screen lock as well as on key removal.
3. `git-remote-gcrypt` leftovers after `kill -9` (`$TMPDIR/git-remote-gcrypt-*`
   with decrypted history) are outside Keyer; a startup cleanup is not
   implemented.
4. `keyer status` does not yet list which slots of a header name credentials
   that no longer exist on any key.
