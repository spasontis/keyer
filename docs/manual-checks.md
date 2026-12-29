# Manual checks

Steps that automated tests cannot perform: touching a real FIDO2 key, key
removal, a second key, steps that need root or administrator rights, locking
a live session. The automated tests (`go test -race ./...`, the
`TestLinuxSandboxClose` sandbox) substitute the key, the vault and the screen
and do not cover these cases.

WARNING: a full close (`keyer close all`, key removal, watcher stop) locks
the screen and clears the SSH agent (`ssh-add -D`). Before steps that close,
save work and have a way to load keys back into the agent.

WARNING: the first runs use the test place `test` with a fake client (a copy
of `sleep` in a temp directory), not real profiles. Real profiles are moved
into a vault only after all steps below pass.

Conventions: "Expected" is the result for which the step passes; any
deviation is recorded together with the command output. Key labels below are
`key-1` and `key-2`, the place is `test`.

## 0. Before checking (any development machine)

1. Static analysis and vulnerabilities, pinned versions:

       for os in linux darwin windows; do GOOS=$os go run honnef.co/go/tools/cmd/staticcheck@2024.1.1 ./...; done
       go run golang.org/x/vuln/cmd/govulncheck@v1.1.3 ./...

   Expected: staticcheck reports nothing for all three OSes; govulncheck
   prints "No vulnerabilities found".
2. Builds for the target OSes:

       GOOS=linux  GOARCH=amd64 go build -o keyer-linux-amd64 ./cmd/keyer
       GOOS=darwin GOARCH=arm64 go build -o keyer-darwin-arm64 ./cmd/keyer
       GOOS=windows GOARCH=amd64 go build -o keyer-windows-amd64.exe ./cmd/keyer

   Expected: three binaries, no build errors.
3. Fake client for the test place: a copy of `sleep` (on Windows, any small
   program with a window) in a separate directory; its path goes into the
   settings of vault `test`, as in `docs/settings.example.json`.

## 1. Linux

### 1.1. Setup (root, once)

1. Packages: `sudo apt install gocryptfs fido2-tools`.
   Expected: `keyer check --no-touch` prints "OK      vault backend
   gocryptfs: available".
2. Integration test with real gocryptfs:

       go test -tags integration -run Integration -v ./internal/vault

   Expected: PASS; the test creates, opens and closes a vault in a temp
   directory, checks mount point mode 0500, refusal with a wrong password and
   `-u -z` with a holder.
3. Key access without root: `ls -l /dev/hidraw*` with the key inserted.
   Expected: the key device has a user ACL (uaccess rule
   `60-fido-id.rules`), `fido2-token -L` lists the key without sudo.

### 1.2. Key and touch

1. Only `key-1` inserted: `keyer key add key-1`.
   Expected: two touch prompts, each with the fingerprint (or the PIN typed
   into `fido2-cred` for the second): the probe, then the creation. An entry
   with `"resident": true` and a `user_id` in `~/.config/keyer/keys.json`;
   `check-request` (the probe) and `key-add` in the journal.
2. Both keys inserted: `keyer key add key-2`.
   Expected: refusal "more than one key inserted: leave one", no touch. Then
   leave only `key-2` and repeat. Expected: a second entry in `keys.json`.
3. Only `key-1` inserted again: `keyer key add again`.
   Expected: one touch (the probe), then the refusal "the key already holds
   a Keyer credential (user <tag>, "key-1" in the key list): nothing
   created"; `keys.json` unchanged. With the PIN:
   `fido2-token -L -r -i <device>` (typed into the tool) lists one
   credential for `keyer:`.
4. `keyer check --key key-1` with a touch.
   Expected: all items OK except "watcher" (not started yet); the first 12
   characters of the output digest are printed. Record the digest: it must
   match on macOS and Windows.
5. Device list: `keyer check --no-touch` without `devices` in `keys.json`.
   Expected: "OK      device list: built-in default, USB IDs 5". With a key
   from another vendor: add its `vendor` and `product` from `lsusb` to
   `devices` (`docs/keys.example.json`); `keyer check --no-touch` then prints
   "device list: keys.json", "FIDO2 key" finds the key, and removing it
   closes the vault as in 1.4.
6. The same without a touch (wait for the timeout).
   Expected: ERROR for the assertion on timeout; `check-request` and
   `check-result` with result `error` in the journal.

### 1.3. Watcher

1. Adjust the paths in `contrib/linux/keyer-watch.service` (lines marked
   WARNING), install:

       install -m 0644 contrib/linux/keyer-watch.service ~/.config/systemd/user/
       systemctl --user daemon-reload
       systemctl --user enable --now keyer-watch.service

   Expected: `systemctl --user status keyer-watch` shows active (running);
   `keyer status` shows "running, key inserted".
2. Remove the key and wait 60 s.
   Expected: the service does not restart (`systemctl --user show
   keyer-watch -p NRestarts` does not grow), the screen is not locked again;
   `keyer status` shows "running, no key".
3. `kill -STOP` the main service process (PID from `systemctl --user show
   keyer-watch -p MainPID`), wait 15 s, then `kill -CONT`.
   Expected: the systemd watchdog kills the process, `keyer close all` runs
   (screen locked), the service starts again.

### 1.4. Vault and key removal

1. `keyer init test key-1`, the phrase from `keyer phrase new` typed in.
   Expected: the phrase is asked before the touch, nothing is printed but
   `ok` and the header path; directories
   `~/.local/share/keyer/test/cipher` and `mnt` (mode 0500).
2. Both keys inserted: `keyer slot add test key-2` (touch `key-1` to unwrap,
   then remove `key-1` and touch `key-2`).
   Expected: after the first touch "Leave only key "key-2" inserted"; the
   second touch only after `key-1` is out. `keyer.json` has two slots of
   kind `fido2-rk` with different `user_id` and the same `prf_input`, and a
   phrase slot.
3. Write the settings `mnt/.keyer/settings.json` with the fake client, then
   `keyer open test` (touch) and `keyer run <client>`.
   Expected: a `fuse.gocryptfs` line with mount point `mnt` in
   `/proc/self/mountinfo`; the client is running; `open-request` precedes
   `open-ok` in the journal.
4. Remove the key.
   Expected within 1–5 s: the client is terminated (one that ignores SIGTERM —
   after 3 s), the vault is unmounted, the mount point is 0500, the client
   link dangles, `ssh-add -l` is empty, the screen is locked. Journal:
   `key-removed`, `close-start`, steps `clients`, `services`, `vault`, `ssh`,
   `screen`, `close-done`.
5. Without the key: `keyer open test`.
   Expected: refusal "watcher not armed".
6. Insert `key-2`, `keyer open test`.
   Expected: the vault opens with a touch of the second key.
7. `keyer close test`, then `keyer open test --phrase`, type the phrase.
   Expected: the vault opens with the phrase; `keyer close all` closes it and
   locks the screen.
8. `keyer open test --pin` (the PIN is typed into `fido2-assert` in the
   terminal).
   Expected: the vault opens. If a correct PIN yields `FIDO_ERR_PIN_INVALID`,
   record the output (`docs/design.md`, §11, item 4).

### 1.5. Screen lock in a live session

1. `keyer close all` from a terminal in a GNOME Wayland session.
   Expected: the screen is locked within 1–2 s; `loginctl show-session
   <session> -p LockedHint` is yes.
2. The same from the service (remove the key with the service running).
   Expected: the screen is locked; if `loginctl` fails, the D-Bus fallback
   `org.freedesktop.ScreenSaver.Lock` is used; the journal has step `screen`
   with result `ok`.

### 1.6. Second layer: udev rule (root)

1. Replace `USER` in `contrib/linux/70-keyer.rules`, install:

       sudo install -m 0644 contrib/linux/70-keyer.rules /etc/udev/rules.d/
       sudo udevadm control --reload

2. Check the second layer separately from the first: open `test`, freeze the
   watcher (`systemctl --user kill -s STOP keyer-watch`), remove the key.
   Expected: the rule restarts the service, `ExecStopPost` runs
   `keyer close all`, the vault is locked. If the service did not restart,
   run `systemctl --user kill -s CONT keyer-watch` and record the output of
   `journalctl --user -u keyer-watch`.
3. A key with a different interface set: `lsusb | grep 1050` — the key PID
   must be in the list `1050:0120, 0402, 0403, 0406, 0407`.
   Expected: the PID is in the list; otherwise add it to `devices` in
   keys.json (`docs/keys.example.json`) and to the udev rule.

### 1.7. Levels, cascade and timers

Places `test` and `test-high`, both with the fake client, both keys
inserted. The steps below close single places: the screen is not locked and
the SSH agent is not cleared.

1. `keyer init test-high key-1`; settings of `test`: `"level": 1`; of
   `test-high`: `"level": 5`. Open both.
   Expected: `keyer status` shows both open.
2. `keyer close test`.
   Expected: both vaults closed; the terminal prints `ok: closing test-high
   too: level above test`; the journal has `close-cascade` with place
   `test-high` and detail `cascade from test; keyer close test`, then
   `close-start`, the `vault` step of `test-high` before the one of `test`.
   No level value appears in the journal.
3. Open both, `keyer close test-high`.
   Expected: only `test-high` closes, no `close-cascade`.
4. Open both, `keyer close all`.
   Expected: the vault step of `test-high` precedes the one of `test`; the
   screen is locked once at the end.
5. Settings of `test`: `"max_open": 2`; `keyer close test`, `keyer open
   test` (the timers are read at open), wait 3 minutes.
   Expected: within 2–2.5 minutes `test` closes; the journal has
   `close-timer` with detail `max-open`; the screen is not locked.
6. Settings of `test`: `"max_open": 0, "idle_close": 2`; reopen, then do
   not touch the keyboard or mouse for 3 minutes.
   Expected: `test` closes within 2–2.5 minutes of idle time; `close-timer`
   with detail `idle-close`. Repeat while typing in a terminal: the place
   stays open. The idle source answers by hand:
   `gdbus call --session --dest org.gnome.Mutter.IdleMonitor --object-path
   /org/gnome/Mutter/IdleMonitor/Core --method
   org.gnome.Mutter.IdleMonitor.GetIdletime` prints `(uint64 N,)`.
7. The same from the service: `journalctl --user -u keyer-watch` shows no
   `idle time unavailable` WARNING (the service sees the session bus).
8. Outside GNOME (or with `gdbus` absent): reopen `test` with
   `idle_close`.
   Expected: one `WARNING: test: user idle time unavailable` line in the
   service log and one `idle-unavailable` journal entry per open; `max_open`
   still closes the place.

### 1.8. On-demand open from a launcher

1. Settings of `test`: the fake client `c`. `keyer close test`, then
   `keyer open test --if-closed; echo $?`.
   Expected: touch requested, exit 0; repeated: `ok: test already open, key
   not queried`, exit 0, no `open-request` in the journal.
2. Adjust and install `contrib/linux/keyer-telegram.desktop` with `Exec=...
   keyer run test/c`; `keyer close test`; start the entry from the GNOME
   application grid.
   Expected: a notification `test: touch the key` (with libnotify-bin); after
   the touch the vault opens and the fake client runs; the journal has
   `open-request`, `open-ok`.
3. Start it again with the place open.
   Expected: no notification, no touch, a second client process.
4. `keyer close test`, start the entry, do not touch the key until the
   timeout (60 s).
   Expected: no client process, the vault stays closed, `open-fail` in the
   journal.
5. Without libnotify-bin (`notify-send` absent): the entry still opens after
   the touch, no notification, the key LED blinks.

### 1.9. Resident credential without keys.json and the OpenPGP key

1. Move `~/.config/keyer/keys.json` away; `keyer open test` with `key-1`,
   then with `key-2`.
   Expected: both open with one touch each; `open-ok` with the slot label
   from the header.
2. `keyer gpg public > key-1.asc` with `key-1`, then the same with `key-2`
   into `key-2.asc`; `keyer gpg public --phrase > phrase.asc` with the
   recovery phrase.
   Expected: one touch each; three different fingerprints on stderr.
   Repeated, the files are byte for byte the same. Record the three
   fingerprints: they must match on macOS (§2.6).
3. `cat key-1.asc key-2.asc phrase.asc >
   ~/.local/share/keyer/test/mnt/.keyer/gpg-recipients.asc` with `test`
   open, then `export GNUPGHOME=$(keyer gpg open test)` (touch `key-1`).
   Expected: the path ends in `mnt/.keyer/gpg`; `gpg --list-secret-keys`
   shows the fingerprint of `key-1`, `gpg --list-keys` all three; `gpg
   --export-secret-keys` works without a prompt (the key is unprotected
   inside the vault, §12.3).
4. `echo x | gpg -e --trust-model always -R <fingerprint of key-2> | gpg -d`
   with `GNUPGHOME` from step 3.
   Expected: decryption fails ("No secret key"): only the inserted key is in
   the agent. With the recipient of `key-1`: `x`.
5. Remove the key.
   Expected: `close-step` `gpg` with result `ok` before `vault` in the
   journal; no `gpg-agent --homedir …/mnt/.keyer/gpg` process (`pgrep -af
   gpg-agent`); after the next open the directory `mnt/.keyer/gpg` does not
   exist.
6. `keyer gpg open test` with a recipients file that lacks the inserted
   key.
   Expected: refusal "the derived key … is not in …", no `gpg` directory.

### 1.10. OpenPGP key without a place

1. No place open, watcher running, the key inserted; the recipients from
   §1.9 step 2 in `~/.config/keyer/gpg-recipients.asc`; then
   `export GNUPGHOME=$(keyer gpg open)` (touch).
   Expected: the path is `$XDG_RUNTIME_DIR/keyer/gpg`; `gpg
   --list-secret-keys` shows the fingerprint of the inserted key; `findmnt
   -T "$GNUPGHOME"` shows `tmpfs`.
2. With that `GNUPGHOME`: `git clone gcrypt::<remote> <dir>` of a
   repository encrypted to the recipients.
   Expected: the clone decrypts.
3. Remove the key.
   Expected: `close-step` `gpg` for `session` with result `ok` in the
   journal; the directory `$XDG_RUNTIME_DIR/keyer/gpg` does not exist; no
   `gpg-agent --homedir …/keyer/gpg` process.
4. With swap on an unencrypted file or partition: `keyer gpg open`.
   Expected: refusal naming the swap device, no touch request.

## 2. macOS

### 2.1. Setup

1. `sudo port install libfido2`, then `/opt/local/bin/fido2-token -L`;
   `keyer check` prints `libfido2 tools: /opt/local/bin, owned by root`.
   Expected: the key is listed as `ioreg://…`, vendor 0x1050.
2. Tests on the Mac: `go test -race ./...`.
   Expected: PASS for all packages, including `*_darwin_test.go`
   (sparsebundle with a fake hdiutil, processes, socket with LOCAL_PEERCRED,
   mlock).
3. Setting "Require password immediately after sleep or screen saver begins".
   Expected: `sysadminctl -screenLock status` reports "immediate"; with a
   password delay the close step `screen` is journaled with result `error`,
   and `keyer check` reports `ERROR   password after display sleep`.

### 2.2. Key and vault

1. `keyer check --key key-1` with the credential made on Linux and without
   `keys.json` on the Mac.
   Expected: the digest matches Linux (step 1.2.4): the resident credential
   is found on the key.
2. `keyer init test key-1`.
   Expected: `~/Library/Application Support/keyer/test/cipher.sparsebundle`;
   `hdiutil info` does not list it; the vault password is not in Keychain
   (search by the disk image name).
3. `keyer open test`.
   Expected: an APFS volume mounted at `mnt`, owned by the user, hidden in
   Finder and Spotlight; `.metadata_never_index` in its root.
4. Open the disk image by double-clicking it in Finder while the place is
   closed.
   Expected: `keyer status` shows FAILED for the place, `keyer open` refuses
   until `keyer close test`.
5. With `test` closed, mount an unencrypted image at its mount point:
   `hdiutil create -size 20m -fs APFS -volname x /tmp/plain.sparsebundle`,
   `chmod 700 mnt`, `hdiutil attach -mountpoint mnt /tmp/plain.sparsebundle`,
   then copy `.keyer-id` from an earlier open into it.
   Expected: `keyer status` shows FAILED ("foreign disk image"), `keyer run
   test/<client>` starts nothing. `keyer close test` detaches it. The same
   with the bundle moved aside and `/tmp/plain.sparsebundle` copied to
   `cipher.sparsebundle`: `keyer open test` fails "not encrypted" after the
   touch and leaves the image detached.

### 2.3. Watcher and removal

1. Install Keyer as in README "Install on macOS", adjust the paths in
   `contrib/darwin/keyer.watch.plist`, install it to `/Library/LaunchAgents`
   owned by root and load it:
   `launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/keyer.watch.plist`.
   Expected: `keyer status` shows "running, key inserted"; `keyer check`
   prints `keyer program: /opt/keyer/bin/keyer, owned by root, hardened
   runtime`.
2. Open `test`, start the fake client, remove the key.
   Expected within 1–5 s: the client is terminated, the disk image is
   detached (`hdiutil info` is empty), `ssh-add -l` is empty, the display is
   off and locked with a password.
3. A key with the full interface set: `ioreg -r -c IOUSBHostDevice -l | grep
   -E 'idVendor|idProduct'`.
   Expected: idVendor 4176 (0x1050), idProduct in the default list.
4. SSH sockets without a place: `machine.json` with `ssh.control_dir` set to
   the `ControlPath` directory of `~/.ssh/config`, no place open. Open a
   master connection with a FIDO key (`ssh <host> true`, touch), check
   `ssh -O check <host>`, remove the key.
   Expected: the socket is gone from the directory, `ssh -O check <host>`
   reports no master, the next `ssh <host>` without the key fails. Journal:
   `key-removed`, `close-step` `ssh` with `ok`. The watcher log has no
   "socket file removed": the system `/usr/bin/ssh` stopped a master opened
   by another OpenSSH build (Homebrew) through the mux protocol.

### 2.4. Levels and timers

1. Steps 1–5 of §1.7 with the sparsebundle vaults.
   Expected: as in §1.7.
2. `ioreg -r -d 1 -c IOHIDSystem | grep HIDIdleTime`.
   Expected: one line `"HIDIdleTime" = N`, N in nanoseconds, growing while
   the keyboard and mouse are untouched.
3. Settings of `test`: `"idle_close": 2`; reopen, stay idle 3 minutes, from
   the launchd agent.
   Expected: `test` closes within 2–2.5 minutes; `close-timer` with detail
   `idle-close`; no `idle-unavailable` entry.

### 2.5. On-demand open from a launcher

1. Step 1 of §1.8.
   Expected: as in §1.8.
2. Automator application from `contrib/darwin/keyer-run-telegram.sh` with
   `keyer run test/c`; close `test`, start the application from Finder.
   Expected: a notification `test: touch the key` (allow notifications for
   Script Editor or osascript when asked); after the touch the disk image is
   attached and the fake client runs.
3. Steps 3 and 4 of §1.8.
   Expected: as in §1.8.

### 2.7. Request panel and SSH touch

1. Build and load the panel: `contrib/darwin/keyer.panel.plist` with real
   paths; `ln -s keyer <dir>/keyer-askpass` next to `keyer`.
   Expected: `keyer requests` in a terminal prints nothing and waits.
2. Without a terminal: `SSH_ASKPASS=<dir>/keyer-askpass
   SSH_ASKPASS_REQUIRE=force ssh -o ControlPath=none -T git@<host> </dev/null`
   with a key of `~/.ssh/config`; touch with the enrolled finger.
   Expected: a blue card `Touch the key`, `<host>` and the source while the
   LED blinks; green `Accepted` after the touch; `keyer requests` prints
   `pending` and `ok`.
3. Step 2, touch with another finger.
   Expected: red `Fingerprint not recognized (N left)`; `ssh` fails.
   Then step 2 with the enrolled finger restores the count.
4. Step 2, no touch.
   Expected: grey `No touch in time` after the key timeout (about 30 s),
   gone 3 s later. A red final card is gone after 4 s.
4a. `keyer open test` from a script as in step 5; `kill -9` the `keyer`
   process while the card is blue.
   Expected: the card hides about 70 s after it appeared; no grey
   `Request gone` card 2 minutes after the start.
5. `keyer open test` from a script (stdin from `/dev/null`).
   Expected: a card `test`, no notification on top of it; green after the
   touch. With the panel stopped: the notification, as in §2.5.
6. Repeat under `keyer ssh`: `ln -s keyer <dir>/keyer-ssh`; step 2 with
   `<dir>/keyer-ssh` instead of `ssh`; touch with another finger twice,
   then with the enrolled finger.
   Expected: one card, red `Fingerprint not recognized` after each miss,
   blue again after 0.7 s (ssh: after its reconnect), green `Accepted` after the third touch; `keyer
   requests` prints one ID; exit code 0. Three misses: the card ends red,
   exit code 255, no fourth request. No touch: the card turns blue again
   after each key timeout, three requests in all.
7. `GIT_SSH_COMMAND=<dir>/keyer-ssh GIT_SSH_VARIANT=ssh git ls-remote
   <ssh remote>` without a terminal, as in step 2; one miss, then a touch.
   Expected: the refs are printed once; no `Permission denied` reaches git.
8. Key queue. `ssh -O exit <host>`; in two terminals, without a terminal
   on stdin as in step 2, `<dir>/keyer-ssh -T git@<host> </dev/null`,
   started within a second.
   Expected: one card; the second prints `Waiting for another key request
   to end`, then runs over the connection the first opened: one touch in
   all, both exit 0. With `keyer open test` in the second terminal: two
   cards, the second grey `In queue: another key request goes first` until
   the first touch, then blue `Touch the key`; no `device not found` and
   no `FIDO_ERR_RX`. With `keyer open test` in both terminals, the place
   closed: the second prints `Waiting for another open of test to end`, then
   `ok: test already open`; one touch in all, `test` stays open.
9. Reads without a touch. `ssh -O exit <host>`; `KEYER_SSH_NO_TOUCH=1
   <dir>/keyer-ssh -T git@<host> </dev/null`.
   Expected: `no open shared connection; the key is not asked`, exit
   code 255, no card, the LED stays dark. After a connection is opened
   with a touch, the same command runs without a card.
10. `ssh` linked to Keyer: `ln -s <dir>/keyer <bin>/ssh`, `<bin>` first in
   `PATH`; `ssh -T git@<host> </dev/null` as in step 6.
   Expected: as in step 6: the real `ssh` from later in `PATH` runs.
11. Touch rule. Run `fido2-assert -G` by hand against the key without a
   panel request (any assertion input).
   Expected: the LED blinks and the panel shows no card — this is the case
   where the user does not touch; the command fails on the key timeout.
   If a coding agent runs on the machine, the same command from the agent
   is refused by its pre-command hook (design §12.1).

### 2.6. OpenPGP key

0. `keyer phrase new` in Terminal.app or iTerm2: write the phrase down,
   press Enter, type it back from the paper.
   Expected: the screen and the scrollback hold no phrase after Enter (scroll
   up); a mistyped character is refused with "nothing is issued"; the
   correct paper prints the fingerprint, and `keyer gpg public --phrase`
   with the same paper prints the same one.
1. `sudo port install gnupg2`; steps 2–6 of §1.9 with
   `~/Library/Application Support/keyer/test/mnt/.keyer/gpg-recipients.asc`.
   Expected: the three fingerprints match those recorded on Linux; the
   GnuPG home is `…/keyer/test/mnt/.keyer/gpg`, and with a longer place name
   `keyer gpg open` refuses with "agent socket path" instead of starting an
   agent that fails.
2. With `GNUPGHOME` from `keyer gpg open`: push to a repository with a
   `gcrypt::` remote whose `gcrypt.participants` are the three fingerprints,
   then clone it on Linux with the phrase key (`keyer gpg open … --phrase`).
   Expected: the clone decrypts; `git log` matches.
3. `gpg_with_open`: `keyer close work`, add `"gpg_with_open": {"work": 1}`
   to `~/Library/Application Support/keyer/machine.json`, `keyer open work`.
   Expected: one card and one touch; `ok: OpenPGP key … same touch` with
   the fingerprint `keyer gpg public` prints; `ls …/work/mnt/.keyer/gpg`
   has `S.gpg-agent`; the journal has `open-request` with `detail:
   with-openpgp`, `open-ok`, then `gpg-open` `ok` with the same detail; a
   `git fetch` of the gcrypt repository shows no card. Remove the key:
   `close-step` `gpg` before `vault`. With `"work": 2` (not in the
   recipients file): the place opens, a WARNING names `keyer gpg open
   work`, no `gpg` directory.

### 2.8. Two keys inserted, touch on the second

Both keys with a Keyer credential (`key-1`, `key-2` in `keys.json`), both
inserted. `fido2-token -L` lists the devices; "second" below is the key of
the second line, whatever port it is in. On Linux the same steps apply.

1. `keyer open test` (or a place with slots of both keys). Expected: both
   LEDs blink; touch the second key: the place opens without waiting, and
   `open-ok` names the slot of the second key. Repeat with a touch on the
   first key: `open-ok` names the first.
2. Right after step 1, within 30 s, `keyer gpg open test`. Expected: both
   LEDs blink again (the key not touched in step 1 may still blink from
   it); a touch on either key loads its OpenPGP key, the message names the
   key (`OpenPGP key … of key "key-2"`), and no `channel busy` error stops
   the request while the other key can answer.
3. `keyer gpg public --key key-1`, then touch the second key (`key-2`)
   first. Expected: nothing happens on that touch (the answer of `key-2` is
   skipped), the request still waits; a touch on `key-1` prints the
   fingerprint recorded for `key-1`. The same with `--key key-2`.
4. A wrong finger on the second key. Expected: "Fingerprint not
   recognized", both LEDs blink again for the repeat; the attempts counter
   of the first key (`fido2-token -I`) is unchanged.
5. `ssh` to a host with both keys in `IdentityFile`, touch the key of the
   second `IdentityFile`. Expected: OpenSSH asks for a second touch (it
   tries the identities in turn); the panel card does not show a miss when
   the first key kept a lower counter from an earlier miss.
6. `keyer key add key-3` with two keys inserted. Expected: refused with
   "more than one key inserted: leave one", nothing asked of the keys.
7. `keyer slot add test key-2` with `key-1` (enrolled) and `key-2` both
   inserted and `test` open. Expected: the first touch on `key-1` unwraps
   the key, then both blink again; a touch on `key-1` is skipped, a touch
   on `key-2` adds the slot; no "Leave only key" line, `test` stays open
   (`keyer status`), and `keyer open test` later opens with `key-2` alone.

## 3. Windows

### 3.1. Setup (administrator, once)

1. Install Dokany and cppcryptfs (signed releases) and the built-in OpenSSH.
   Expected: `keyer check --no-touch` reports the vault backend as
   available.
2. Tests on Windows: `go test ./...`.
   Expected: PASS, including the fake cppcryptfsctl, the holder process, the
   socket and Harden.

### 3.2. Key

1. Credentials are not created on Windows. A resident credential needs no
   `keys.json`; for a credential with an ID, copy `keys.json` from Linux or
   macOS to `%LOCALAPPDATA%\keyer\`.
2. `keyer check` (resident credential, empty allow list).
   Expected: the Windows Hello dialog; the digest matches Linux step 1.2.4.
   Record whether the dialog shows an account choice.
3. `keyer check --key key-1` (credential with an ID).
   Expected: the Windows Hello dialog asks for a touch and fingerprint or
   PIN; the digest matches Linux. On mismatch, record the API version
   (`WebAuthNGetApiVersionNumber`) and the output: raw-salt flag handling may
   differ (`docs/design.md`, §11, item 1).
4. Both keys in the key list, only `key-2` inserted: `keyer open test`.
   Expected: the system dialog appears for each slot in turn (known
   limitation: Windows does not distinguish a cancel from a foreign key).

### 3.3. Watcher, vault, removal

1. Import the task: `schtasks /Create /XML contrib\windows\keyer-watch.xml /TN
   keyer-watch` after adjusting the paths.
   Expected: the task starts at logon; `keyer status` shows "running".
   Watcher console window: closing the window closes the vaults.
2. Copy the vault `test` from Linux (gocryptfs format) or create it with
   `keyer init test` while the watcher is running.
   Expected: without the watcher, `init` and `open` refuse.
3. `keyer open test`.
   Expected: a Dokany volume in directory `mnt`; the password is not visible
   in the cppcryptfs process arguments (Task Manager, "Command line" column).
4. Remove the key.
   Expected within 1–5 s: the client window received a close, the process is
   terminated after 3 s, the volume is unmounted, `ssh-add -l` is empty, the
   workstation is locked.
5. End the watcher process in Task Manager.
   Expected: cppcryptfs exits with it, volumes are unmounted.

### 3.4. Levels and timers

1. Steps 1–5 of §1.7 with the cppcryptfs vaults.
   Expected: as in §1.7.
2. Settings of `test`: `"idle_close": 2`; reopen, stay idle 3 minutes with
   the watcher started by the scheduled task (user session).
   Expected: `test` closes within 2–2.5 minutes; `close-timer` with detail
   `idle-close`; no `idle-unavailable` entry. A watcher started outside the
   user session (service account) would see no input: record the result.

### 3.5. On-demand open from a shortcut

1. `keyer open test --if-closed` in PowerShell, then `$LASTEXITCODE`.
   Expected: the Windows Hello dialog, exit 0; repeated: no dialog, exit 0.
2. A desktop shortcut with target `C:\example\keyer.exe run test/c`;
   close `test`, start the shortcut.
   Expected: the Windows Hello dialog is the prompt (no extra
   notification); after the touch the volume is mounted and the client
   runs. Cancelling the dialog starts nothing and leaves the vault closed.

## 4. Result

For each OS record: date, OS version, key model and PID, number of the step
with a deviation, command output and the journal line. Passed steps are
reflected in `docs/design.md`, §11 (Open items: on-device checks), by
removing the corresponding item.
