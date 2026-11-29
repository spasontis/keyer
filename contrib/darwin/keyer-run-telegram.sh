#!/bin/sh
# Launcher: opens the place on demand and starts a client from it.
#
# keyer run personal/telegram opens the place "personal" if it is closed
# (key touch; a notification from osascript asks for it), then starts
# client "telegram" from the settings inside the vault. If the open fails
# or is cancelled, nothing starts and the exit code is not 0.
#
# Use as an application: Automator, new Application, action "Run Shell
# Script", shell /bin/sh, body: the exec line below; save to
# ~/Applications. Or run this file directly from a terminal.
#
# WARNING: the program path, the place and the client names are examples;
# replace them. In the settings, the client exec is the program inside the
# bundle (/Applications/Example.app/Contents/MacOS/Example), not "open -a":
# the client is matched by its full program path at close.

exec /opt/keyer/bin/keyer run personal/telegram
