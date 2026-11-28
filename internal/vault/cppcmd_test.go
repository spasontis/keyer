package vault

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf16"
)

const cppTestPW = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd" // 42 base64url characters

func TestCheckVaultPassword(t *testing.T) {
	if err := checkVaultPassword([]byte(cppTestPW)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "short", cppTestPW + `"`, cppTestPW + " x", strings.Repeat("a", 129), "éééééééééééééééé"} {
		if checkVaultPassword([]byte(bad)) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestQuoteArg(t *testing.T) {
	cases := map[string]string{
		`C:\x\cipher`:                 `C:\x\cipher`,
		`--mount=C:\Users\a b\cipher`: `"--mount=C:\Users\a b\cipher"`,
		`C:\a b\`:                     `"C:\a b\\"`,
		`say "hi"`:                    `"say \"hi\""`,
		`a\"b c`:                      `"a\\\"b c"`,
		``:                            `""`,
		`C:\Users\Usér\x y\mnt`:       `"C:\Users\Usér\x y\mnt"`,
	}
	for in, want := range cases {
		if got := QuoteArg(in); got != want {
			t.Errorf("%q: %q, expected %q", in, got, want)
		}
	}
}

func TestMountMessage(t *testing.T) {
	msg, err := MountMessage(`C:\Program Files\cppcryptfs\cppcryptfs.exe`, `C:\Users\example\AppData\Local\keyer\work\cipher`, `C:\Users\example\AppData\Local\keyer\work\mnt`, []byte(cppTestPW))
	if err != nil {
		t.Fatal(err)
	}
	if msg[len(msg)-1] != 0 {
		t.Fatal("no terminating NUL")
	}
	s := string(utf16.Decode(msg[:len(msg)-1]))
	want := `0001"C:\Program Files\cppcryptfs\cppcryptfs.exe" --mount=C:\Users\example\AppData\Local\keyer\work\cipher --drive=C:\Users\example\AppData\Local\keyer\work\mnt --password=` + cppTestPW
	if s != want {
		t.Fatalf("message:\n%s\nexpected:\n%s", s, want)
	}
	wipe16(msg)
	for _, c := range msg {
		if c != 0 {
			t.Fatal("message not zeroed")
		}
	}
	if _, err := MountMessage(`C:\x.exe`, `C:\c`, `C:\m`, []byte("bad pass word with spaces")); err == nil {
		t.Fatal("password with spaces accepted")
	}
	if _, err := MountMessage(``, `C:\c`, `C:\m`, []byte(cppTestPW)); err == nil {
		t.Fatal("empty path accepted")
	}
}

func TestParseCtlResponse(t *testing.T) {
	ok := []string{"00000000", "0000", "0", "00000000\x00", "0000 mounted"}
	for _, r := range ok {
		if err := ParseCtlResponse(r); err != nil {
			t.Errorf("%q: %v", r, err)
		}
	}
	bad := []string{"00000001invalid password", "0001", "1 error", "", "mounted", "\x00"}
	for _, r := range bad {
		if err := ParseCtlResponse(r); err == nil {
			t.Errorf("%q accepted", r)
		}
	}
	if err := ParseCtlResponse("00000001wrong password\r\nmore"); err == nil || !strings.Contains(err.Error(), "wrong password") || strings.Contains(err.Error(), "more") {
		t.Fatalf("error text: %v", err)
	}
}

func TestArgsHaveNoPassword(t *testing.T) {
	all := append(append(InitArgs(`C:\c`), MountArgs(`C:\c`, `C:\m`)...), UnmountArgs(`C:\m`, true)...)
	for _, a := range all {
		if strings.Contains(a, "password") || strings.HasPrefix(a, "-p") {
			t.Fatalf("argument with password: %q", a)
		}
	}
	if got := UnmountArgs(`C:\m`, false); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

func TestPasswordInput(t *testing.T) {
	in, err := PasswordInput([]byte(cppTestPW), 2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(in, []byte(cppTestPW+"\r\n"+cppTestPW+"\r\n")) {
		t.Fatalf("%q", in)
	}
	if _, err := PasswordInput([]byte("x"), 1); err == nil {
		t.Fatal("short password accepted")
	}
}

func TestSameWinPath(t *testing.T) {
	if !sameWinPath(`\\?\C:\Program Files\cppcryptfs\cppcryptfs.exe`, `c:\program files\cppcryptfs\CPPCRYPTFS.EXE`) {
		t.Fatal("identical paths did not match")
	}
	if sameWinPath(`C:\a\cppcryptfs.exe`, `C:\b\cppcryptfs.exe`) || sameWinPath(``, ``) {
		t.Fatal("different paths matched")
	}
}
