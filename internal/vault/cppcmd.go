package vault

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// cppcryptfs control pipe. A running cppcryptfs listens on a named
// pipe; cppcryptfsctl sends its whole command line into it, and
// cppcryptfs parses it as its own arguments. The password goes over the pipe,
// not as a process argument.
//
// WARNING: the pipe name, version prefix and response format are taken from the
// cppcryptfsctl description and not verified against cppcryptfs sources on a device. The
// response is parsed leniently (see ParseCtlResponse); an unknown response is refused.
const (
	CppPipeName    = `\\.\pipe\cppcryptfs_cmd`
	cppPipeVersion = "0001"
	cppMaxMessage  = 64 << 10
	cppVolumeName  = "keyer"
	cppCipherDir   = "cipher"
	cppConfFile    = "gocryptfs.conf"
)

// checkVaultPassword checks the backend password: 16-128 base64url characters. Other
// characters in the cppcryptfs command line would require quoting and parsing.
func checkVaultPassword(pw []byte) error {
	if len(pw) < 16 || len(pw) > 128 {
		return errors.New("invalid vault password length")
	}
	for _, c := range pw {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return errors.New("vault password: character outside base64url")
		}
	}
	return nil
}

// QuoteArg quotes an argument per CommandLineToArgvW rules: quotes
// if it contains a space, tab or quote; backslashes before a quote
// and at the end are doubled. Not used for passwords.
func QuoteArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes*2+1))
			slashes = 0
			b.WriteByte('"')
			continue
		default:
			if slashes > 0 {
				b.WriteString(strings.Repeat(`\`, slashes))
				slashes = 0
			}
			b.WriteByte(c)
			continue
		}
	}
	b.WriteString(strings.Repeat(`\`, slashes*2))
	b.WriteByte('"')
	return b.String()
}

// MountMessage builds the control pipe message: version prefix, mount command
// line, the password as the last argument, a terminating NUL. The password
// is converted to UTF-16 per character, without an intermediate string; the caller
// zeroes the result.
func MountMessage(exe, cipher, mnt string, pw []byte) ([]uint16, error) {
	if err := checkVaultPassword(pw); err != nil {
		return nil, err
	}
	for _, p := range []string{exe, cipher, mnt} {
		if p == "" || strings.ContainsRune(p, 0) {
			return nil, errors.New("path is empty or contains NUL")
		}
	}
	head := cppPipeVersion + QuoteArg(exe) + " " + QuoteArg("--mount="+cipher) + " " + QuoteArg("--drive="+mnt) + " --password="
	msg := make([]uint16, 0, len(head)+len(pw)+1)
	msg = append(msg, utf16.Encode([]rune(head))...)
	for _, c := range pw {
		msg = append(msg, uint16(c))
	}
	msg = append(msg, 0)
	if len(msg)*2 > cppMaxMessage {
		wipe16(msg)
		return nil, errors.New("control pipe message too long")
	}
	return msg, nil
}

func wipe16(b []uint16) {
	for i := range b {
		b[i] = 0
	}
}

// ParseCtlResponse parses a cppcryptfs response: a leading digit code (zeros
// mean success), then text. A response without a code is refused: wrong protocol.
func ParseCtlResponse(resp string) error {
	resp = strings.TrimRight(resp, "\x00")
	n := 0
	for n < len(resp) && n < 8 && resp[n] >= '0' && resp[n] <= '9' {
		n++
	}
	if n == 0 {
		return fmt.Errorf("cppcryptfs response not parsed: %q", clip(resp))
	}
	text := strings.TrimSpace(resp[n:])
	if strings.Trim(resp[:n], "0") == "" {
		return nil
	}
	if text == "" {
		text = "code " + resp[:n]
	}
	return fmt.Errorf("cppcryptfs: %s", clip(text))
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// InitArgs returns cppcryptfsctl arguments to create a vault. The password is not
// in the arguments: cppcryptfsctl asks for it twice, answers go to stdin.
func InitArgs(cipher string) []string {
	return []string{"--init=" + cipher, "--volumename=" + cppVolumeName}
}

// MountArgs returns cppcryptfsctl arguments to mount without the password in
// the arguments: the password is prompted for and goes to stdin.
func MountArgs(cipher, mnt string) []string {
	return []string{"--mount=" + cipher, "--drive=" + mnt}
}

// UnmountArgs unmounts the mount point; force works with open files.
func UnmountArgs(mnt string, force bool) []string {
	a := []string{"--unmount=" + mnt}
	if force {
		a = append(a, "--force")
	}
	return a
}

// PasswordInput returns answers to cppcryptfsctl password prompts: times lines with
// CRLF. The caller zeroes the result.
func PasswordInput(pw []byte, times int) ([]byte, error) {
	if err := checkVaultPassword(pw); err != nil {
		return nil, err
	}
	out := make([]byte, 0, (len(pw)+2)*times)
	for i := 0; i < times; i++ {
		out = append(out, pw...)
		out = append(out, '\r', '\n')
	}
	return out, nil
}

// sameWinPath reports whether Windows paths match ignoring case and the \\?\ prefix.
func sameWinPath(a, b string) bool {
	norm := func(p string) string {
		p = strings.ReplaceAll(p, "/", `\`)
		p = strings.TrimPrefix(p, `\\?\`)
		return strings.ToUpper(strings.TrimRight(p, `\`))
	}
	return a != "" && b != "" && norm(a) == norm(b)
}
