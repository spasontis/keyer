// Package toolcheck checks that an external program Keyer hands secrets to
// cannot be replaced by the user's own processes.
//
// A program that sees a secret (the libfido2 tools see the hmac-secret
// output, gpg and its agent see the derived OpenPGP key) is part of what
// keeps the vault closed. If a process of the same user can overwrite the
// program, one of the libraries it loads, or a directory on the way to them,
// it captures every later secret. So the program, its libraries and every
// directory up to the root must be owned by root and not writable by group
// or others, as a system package manager installs them (MacPorts, the
// distribution packages on Linux), unlike a user-owned prefix (Homebrew).
package toolcheck
