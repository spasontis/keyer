package fido

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spasontis/keyer/internal/config"
)

// The fake fido2-token, fido2-assert and fido2-cred are the test binary itself,
// started by a shell script from t.TempDir(). No real key is touched.

const fakeDevKey = "fake device key"

func fakeOut(salt []byte) []byte {
	m := hmac.New(sha256.New, []byte(fakeDevKey))
	m.Write(salt)
	return m.Sum(nil)
}

func TestFakeProgram(t *testing.T) {
	mode := os.Getenv("KEYER_FAKE")
	if mode == "" {
		t.Skip("helper process")
	}
	args := flag0(os.Args)
	if log := os.Getenv("KEYER_FAKE_LOG"); log != "" {
		f, _ := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		fmt.Fprintln(f, mode, strings.Join(args, " "))
		f.Close()
	}
	sc := bufio.NewScanner(os.Stdin)
	var in []string
	for sc.Scan() {
		in = append(in, sc.Text())
	}
	fail := func(code string) {
		fmt.Fprintf(os.Stderr, "fido2: fido_dev_x: %s\n", code)
		os.Exit(1)
	}
	switch mode {
	case "token":
		fmt.Println("/dev/hidraw9: vendor=0x20a0, product=0x42b1 (Nitrokey 3)")
		fmt.Println("/dev/hidraw8: vendor=0x1050, product=0x0406 (Yubico YubiKey OTP+FIDO+CCID)")
		fmt.Println("/dev/hidraw7: vendor=0x1050, product=0x0402 (Yubico YubiKey FIDO)")
	case "token-empty":
	case "assert", "assert-up":
		if mode == "assert-up" {
			fail("FIDO_ERR_UP_REQUIRED")
		}
		dev := args[len(args)-1]
		if len(in) != 4 {
			fail("FIDO_ERR_INVALID_ARGUMENT")
		}
		if dev != "/dev/hidraw7" || in[2] != base64.StdEncoding.EncodeToString([]byte("cred-ok")) {
			fail("FIDO_ERR_NO_CREDENTIALS")
		}
		salt, err := base64.StdEncoding.DecodeString(in[3])
		if err != nil || len(salt) != 32 {
			fail("FIDO_ERR_INVALID_ARGUMENT")
		}
		fmt.Println(in[0])
		fmt.Println(in[1])
		fmt.Println("AAAA")
		fmt.Println("AAAA")
		fmt.Println(base64.StdEncoding.EncodeToString(fakeOut(salt)))
	case "assert-garbage":
		fmt.Println("single line")
	case "assert-rk", "assert-rk-two":
		// Resident credential: no credential ID in the input, user ID in the
		// output, only /dev/hidraw7 holds the credential.
		dev := args[len(args)-1]
		if len(in) != 3 {
			fail("FIDO_ERR_INVALID_ARGUMENT")
		}
		if dev != "/dev/hidraw7" {
			fail("FIDO_ERR_NO_CREDENTIALS")
		}
		// libfido2 takes one salt of 32 bytes or two as 64 and answers
		// with an output of the same length.
		salt, err := base64.StdEncoding.DecodeString(in[2])
		if err != nil || (len(salt) != 32 && len(salt) != 64) {
			fail("FIDO_ERR_INVALID_ARGUMENT")
		}
		out := fakeOut(salt[:32])
		if len(salt) == 64 {
			out = append(out, fakeOut(salt[32:])...)
		}
		n := 1
		if mode == "assert-rk-two" {
			n = 2
		}
		for i := 0; i < n; i++ {
			fmt.Println(in[0])
			fmt.Println(in[1])
			fmt.Println("AAAA")
			fmt.Println("AAAA")
			fmt.Println(base64.StdEncoding.EncodeToString(fakeUserID(i)))
			fmt.Println(base64.StdEncoding.EncodeToString(out))
		}
	case "assert-rk-wait", "assert-rk-both", "assert-rk-miss", "assert-rk-busy", "assert-wait":
		// Two keys, both asked at once. /dev/hidraw8 is first in the list:
		// -wait and -miss leave it waiting for a touch that never comes
		// (the test kills it), -busy has it busy, -both has it answer at
		// once with another user ID. /dev/hidraw7 is the key the owner
		// touches: it answers (or misses, -miss) a moment later.
		dev := args[len(args)-1]
		if dev == "/dev/hidraw8" {
			switch mode {
			case "assert-rk-busy":
				fail("FIDO_ERR_CHANNEL_BUSY")
			case "assert-rk-both":
			default:
				time.Sleep(time.Minute)
				fail("FIDO_ERR_ACTION_TIMEOUT")
			}
		} else {
			time.Sleep(300 * time.Millisecond)
			if mode == "assert-rk-miss" {
				fail("FIDO_ERR_UV_INVALID")
			}
		}
		salt, err := base64.StdEncoding.DecodeString(in[len(in)-1])
		if err != nil || len(salt) != 32 {
			fail("FIDO_ERR_INVALID_ARGUMENT")
		}
		fmt.Println(in[0])
		fmt.Println(in[1])
		fmt.Println("AAAA")
		fmt.Println("AAAA")
		if mode != "assert-wait" {
			uid := fakeUserID(0)
			if dev == "/dev/hidraw8" {
				uid = fakeUserID(1)
			}
			fmt.Println(base64.StdEncoding.EncodeToString(uid))
		}
		fmt.Println(base64.StdEncoding.EncodeToString(fakeOut(salt)))
	case "assert-rk-nouser":
		fmt.Println(in[0])
		fmt.Println(in[1])
		fmt.Println("AAAA")
		fmt.Println("AAAA")
		fmt.Println("")
		fmt.Println(base64.StdEncoding.EncodeToString(fakeOut(make([]byte, 32))))
	case "cred":
		if len(in) != 4 {
			fail("FIDO_ERR_INVALID_ARGUMENT")
		}
		for _, l := range []string{in[0], in[1], "packed", "AAAA", base64.StdEncoding.EncodeToString([]byte("new-cred")), "AAAA"} {
			fmt.Println(l)
		}
	}
	os.Exit(0)
}

// fakeUserID is the user ID of the i-th fake resident credential: 32 bytes,
// longer than the 16 Keyer writes, to check that the length is not assumed.
func fakeUserID(i int) []byte {
	return []byte(fmt.Sprintf("user-%d-0123456789abcdef0123456789", i))[:32]
}

func flag0(a []string) []string {
	for i, s := range a {
		if s == "--" {
			return a[i+1:]
		}
	}
	return nil
}

// fakeTool writes a script that runs the test binary in the given mode.
func fakeTool(t *testing.T, dir, name, mode string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts only on Linux and macOS")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	script := fmt.Sprintf("#!/bin/sh\nKEYER_FAKE=%s KEYER_FAKE_LOG=%s exec %q -test.run='^TestFakeProgram$' -- \"$@\"\n",
		mode, filepath.Join(dir, "calls.log"), exe)
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func newFakeCLI(t *testing.T, assertMode, tokenMode string) (*CLI, string) {
	dir := t.TempDir()
	c, err := NewCLI(fakeTool(t, dir, "fido2-assert", assertMode), fakeTool(t, dir, "fido2-cred", "cred"), fakeTool(t, dir, "fido2-token", tokenMode), config.DefaultUSBIDs...)
	if err != nil {
		t.Fatal(err)
	}
	return c, dir
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestCLIDevicesFilter(t *testing.T) {
	c, _ := newFakeCLI(t, "assert", "token")
	devs, err := c.Devices(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 2 || devs[0].Path != "/dev/hidraw8" || devs[1].PID != 0x0402 {
		t.Fatalf("devices %+v", devs)
	}
}

func TestCLIHMACSecret(t *testing.T) {
	c, dir := newFakeCLI(t, "assert", "token")
	salt := PRFSalt([]byte("slot input"))
	out, err := c.HMACSecret(ctx(t), AssertRequest{RPID: "keyer:", CredID: []byte("cred-ok"), Salt: salt})
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(out.Bytes(), fakeOut(salt[:])) {
		t.Fatal("output mismatch")
	}
	// The first device has no credential and is skipped, the second responds.
	calls, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	s := string(calls)
	if !strings.Contains(s, "assert -G -h -t up=true -t uv=true /dev/hidraw8") ||
		!strings.Contains(s, "assert -G -h -t up=true -t uv=true /dev/hidraw7") {
		t.Fatalf("calls:\n%s", s)
	}
	// No secrets or salt in arguments.
	if strings.Contains(s, base64.StdEncoding.EncodeToString(salt[:])) || strings.Contains(s, "cred-ok") {
		t.Fatalf("salt or credential in arguments:\n%s", s)
	}
}

func TestCLIPinArgs(t *testing.T) {
	got := strings.Join(AssertArgs("/dev/hidraw7", true), " ")
	if got != "-G -h -t up=true -v /dev/hidraw7" {
		t.Fatalf("arguments with PIN: %s", got)
	}
}

func TestCLIErrors(t *testing.T) {
	cases := []struct {
		assert, token string
		cred          string
		want          error
	}{
		{"assert", "token", "cred-other", ErrNoCredentials},
		{"assert-up", "token", "cred-ok", ErrUPRequired},
		{"assert", "token-empty", "cred-ok", ErrNoDevice},
		{"assert-garbage", "token", "cred-ok", ErrProtocol},
	}
	for _, c := range cases {
		cli, _ := newFakeCLI(t, c.assert, c.token)
		_, err := cli.HMACSecret(ctx(t), AssertRequest{RPID: "keyer:", CredID: []byte(c.cred)})
		if !errors.Is(err, c.want) {
			t.Errorf("%s/%s/%s: %v, want %v", c.assert, c.token, c.cred, err, c.want)
		}
	}
}

func TestCLIMakeCredential(t *testing.T) {
	cli, _ := newFakeCLI(t, "assert", "token")
	// Two keys inserted: refused.
	if _, err := cli.MakeCredential(ctx(t), CredentialRequest{RPID: "keyer:", UserName: "keyer", UserID: []byte{1}}); err == nil {
		t.Fatal("two keys: credential created")
	}
	// The filter leaves one device.
	cli2, _ := newFakeCLI(t, "assert", "token")
	cli2.IDs = []config.USBID{{VID: 0x20a0, PID: 0x42b1}}
	cred, err := cli2.MakeCredential(ctx(t), CredentialRequest{RPID: "keyer:", UserName: "keyer", UserID: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	if string(cred.ID) != "new-cred" || cred.Device.Path != "/dev/hidraw9" {
		t.Fatalf("credential %+v", cred)
	}
	if got := strings.Join(CredArgs("/dev/x", false), " "); got != "-M -h -v -c 3 /dev/x es256" {
		t.Fatalf("fido2-cred arguments: %s", got)
	}
	if got := strings.Join(CredArgs("/dev/x", true), " "); got != "-M -h -r -v -c 3 /dev/x es256" {
		t.Fatalf("fido2-cred arguments, resident: %s", got)
	}
}

// Devices keeps only devices whose vendor and product IDs are both in the
// device list.
func TestCLIDeviceList(t *testing.T) {
	cases := map[string]struct {
		ids  []config.USBID
		want []string
	}{
		"no list":      {nil, []string{"/dev/hidraw9", "/dev/hidraw8", "/dev/hidraw7"}},
		"default list": {config.DefaultUSBIDs, []string{"/dev/hidraw8", "/dev/hidraw7"}},
		"other vendor": {[]config.USBID{{VID: 0x20a0, PID: 0x42b1}}, []string{"/dev/hidraw9"}},
		"one product":  {[]config.USBID{{VID: 0x1050, PID: 0x0402}}, []string{"/dev/hidraw7"}},
		"vendor only":  {[]config.USBID{{VID: 0x1050, PID: 0x0407}}, nil},
		"product only": {[]config.USBID{{VID: 0x20a1, PID: 0x42b1}}, nil},
	}
	for name, c := range cases {
		cli, _ := newFakeCLI(t, "assert", "token")
		cli.IDs = c.ids
		devs, err := cli.Devices(ctx(t))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, d := range devs {
			got = append(got, d.Path)
		}
		if strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	// The hmac-secret assertion uses the same filter: the listed device
	// without the credential is the only candidate.
	cli, _ := newFakeCLI(t, "assert", "token")
	cli.IDs = []config.USBID{{VID: 0x20a0, PID: 0x42b1}}
	if _, err := cli.HMACSecret(ctx(t), AssertRequest{RPID: "keyer:", CredID: []byte("cred-ok")}); err == nil {
		t.Fatal("unlisted device used for the assertion")
	}
}

func TestParseError(t *testing.T) {
	cases := map[string]error{
		"fido2-assert: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS": ErrNoCredentials,
		"FIDO_ERR_PIN_INVALID":                     ErrPINInvalid,
		"FIDO_ERR_UV_BLOCKED":                      ErrUVBlocked,
		"FIDO_ERR_ACTION_TIMEOUT":                  ErrTimeout,
		"FIDO_ERR_PIN_BLOCKED":                     ErrPINBlocked,
		"FIDO_ERR_SOMETHING_NEW":                   ErrProtocol,
		"fido2-assert: open /dev/hidraw7: failure": ErrProtocol,
	}
	for in, want := range cases {
		if err := ParseError([]byte(in)); !errors.Is(err, want) {
			t.Errorf("%q: %v", in, err)
		}
	}
	var fe *Error
	if !errors.As(ParseError([]byte("FIDO_ERR_UP_REQUIRED")), &fe) || fe.Code != "FIDO_ERR_UP_REQUIRED" {
		t.Fatal("code not preserved")
	}
}

func TestNewCLIRelative(t *testing.T) {
	if _, err := NewCLI("fido2-assert", "/x", "/y"); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestParseTokenList(t *testing.T) {
	out := "ioreg://4294971366: vendor=0x1050, product=0x0406 (Yubico YubiKey OTP+FIDO+CCID)\n"
	d, err := ParseTokenList([]byte(out))
	if err != nil || len(d) != 1 || d[0].Path != "ioreg://4294971366" || d[0].VID != 0x1050 {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := ParseTokenList([]byte("garbage\n")); !errors.Is(err, ErrProtocol) {
		t.Fatalf("garbage: %v", err)
	}
}

// shTool writes a shell script with the given body.
func shTool(t *testing.T, dir, name, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts only on Linux and macOS")
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// Output above the limit is a protocol error, not a truncated parse.
func TestCLIOutputOverflow(t *testing.T) {
	dir := t.TempDir()
	tok := shTool(t, dir, "fido2-token", "head -c 70000 /dev/zero | tr '\\0' 'x'")
	c, err := NewCLI(tok, tok, tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Devices(ctx(t)); !errors.Is(err, ErrProtocol) {
		t.Fatalf("overflow: %v", err)
	}
}

// Cancel unblocks the read even if a child of the tool holds the output pipe.
func TestCLITimeoutWithHeldPipe(t *testing.T) {
	dir := t.TempDir()
	tok := shTool(t, dir, "fido2-token", "sleep 8 & sleep 8")
	c, err := NewCLI(tok, tok, tok)
	if err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Devices(cctx); !errors.Is(err, ErrTimeout) {
		t.Fatalf("deadline: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("cancel took %v", d)
	}
}

// A resident credential: -r in the arguments, three input lines without a
// credential ID, the user ID from the fifth output line, the hmac-secret
// output from the sixth; a key without the credential is skipped.
func TestCLIDiscover(t *testing.T) {
	c, dir := newFakeCLI(t, "assert-rk", "token")
	salt := PRFSalt([]byte("resident input"))
	got, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:", Salt: salt})
	if err != nil {
		t.Fatal(err)
	}
	defer got.HMAC.Destroy()
	if !hmac.Equal(got.HMAC.Bytes(), fakeOut(salt[:])) {
		t.Fatal("output mismatch")
	}
	if string(got.UserID) != string(fakeUserID(0)) || len(got.UserID) != 32 {
		t.Fatalf("user ID %q", got.UserID)
	}
	if got.Device.Path != "/dev/hidraw7" {
		t.Fatalf("device %+v", got.Device)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	s := string(calls)
	if !strings.Contains(s, "assert-rk -G -r -h -t up=true -t uv=true /dev/hidraw8") ||
		!strings.Contains(s, "assert-rk -G -r -h -t up=true -t uv=true /dev/hidraw7") {
		t.Fatalf("calls:\n%s", s)
	}
	if strings.Contains(s, base64.StdEncoding.EncodeToString(salt[:])) {
		t.Fatalf("salt in arguments:\n%s", s)
	}
	if got := strings.Join(DiscoverArgs("/dev/x", true), " "); got != "-G -r -h -t up=true -v /dev/x" {
		t.Fatalf("arguments with PIN: %s", got)
	}
}

// Two salts in one assertion: a 64-byte salt goes to the tool, the
// 64-byte output is split into the two outputs. A 32-byte answer to two
// salts is a protocol error.
func TestCLIDiscoverTwoSalts(t *testing.T) {
	c, _ := newFakeCLI(t, "assert-rk", "token")
	salt := PRFSalt([]byte("resident input"))
	salt2 := PRFSalt([]byte("second input"))
	got, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:", Salt: salt, Salt2: &salt2})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Destroy()
	if !hmac.Equal(got.HMAC.Bytes(), fakeOut(salt[:])) || got.HMAC2 == nil || !hmac.Equal(got.HMAC2.Bytes(), fakeOut(salt2[:])) {
		t.Fatal("output mismatch")
	}
	one, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:", Salt: salt})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Destroy()
	if one.HMAC2 != nil || !hmac.Equal(one.HMAC.Bytes(), got.HMAC.Bytes()) {
		t.Fatal("one salt: the first output must not depend on the second salt")
	}
	line := []byte(base64.StdEncoding.EncodeToString(fakeOut(salt[:])))
	lines := [][]byte{[]byte("cdh"), []byte("keyer:"), []byte("AAAA"), []byte("AAAA"), []byte(base64.StdEncoding.EncodeToString(fakeUserID(0))), line}
	if _, err := parseDiscover(lines, "keyer:", true); !errors.Is(err, ErrProtocol) {
		t.Fatalf("32-byte output for two salts: %v", err)
	}
}

// Two Keyer credentials on one key are refused: the answer would depend on
// the order the key keeps them in. An empty user ID is a protocol error.
func TestCLIDiscoverErrors(t *testing.T) {
	cases := map[string]error{
		"assert-rk-two":    ErrManyCredentials,
		"assert-rk-nouser": ErrProtocol,
		"assert-garbage":   ErrProtocol,
		"assert-up":        ErrUPRequired,
	}
	for mode, want := range cases {
		c, _ := newFakeCLI(t, mode, "token")
		c.IDs = []config.USBID{{VID: 0x1050, PID: 0x0402}}
		got, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:"})
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", mode, err, want)
		}
		if got.HMAC != nil {
			t.Errorf("%s: output returned with an error", mode)
		}
	}
	c, _ := newFakeCLI(t, "assert-rk", "token")
	c.IDs = []config.USBID{{VID: 0x1050, PID: 0x0406}}
	if _, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:"}); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("key without the credential: %v", err)
	}
}

// key add on the resident path passes -r to fido2-cred.
func TestCLIMakeResident(t *testing.T) {
	cli, dir := newFakeCLI(t, "assert", "token")
	cli.IDs = []config.USBID{{VID: 0x1050, PID: 0x0402}}
	if _, err := cli.MakeCredential(ctx(t), CredentialRequest{RPID: "keyer:", UserName: "keyer", UserID: make([]byte, 16), Resident: true}); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	if !strings.Contains(string(calls), "cred -M -h -r -v -c 3 /dev/hidraw7 es256") {
		t.Fatalf("calls:\n%s", calls)
	}
	if _, err := cli.MakeCredential(ctx(t), CredentialRequest{RPID: "keyer:", UserName: "keyer", UserID: make([]byte, MaxUserID+1), Resident: true}); err == nil {
		t.Fatal("user ID above 64 bytes accepted")
	}
}

func TestParseCounters(t *testing.T) {
	out := "proto: 0x02\noptions: rk, up, uv, alwaysUv\npin retries: 8\nuv retries: 3\nplatform uv attempt(s): 3\nuv count since last pin: 7\n"
	c := ParseCounters(bytes.Split([]byte(out), []byte("\n")))
	if c.UVRetries != 3 {
		t.Fatalf("%+v", c)
	}
	c = ParseCounters([][]byte{[]byte("pin retries: 8")})
	if c.UVRetries != -1 {
		t.Fatalf("%+v", c)
	}
}

// Two keys inserted, the owner touches the second in the list: every key
// is asked at once and the touched one answers, without waiting for the
// first to time out. The first is killed, and Discover waits for it.
func TestCLIDiscoverAnyKey(t *testing.T) {
	c, dir := newFakeCLI(t, "assert-rk-wait", "token")
	salt := PRFSalt([]byte("resident input"))
	start := time.Now()
	got, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:", Salt: salt})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Destroy()
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("answer after %v: the first key was waited for", d)
	}
	if got.Device.Path != "/dev/hidraw7" || !hmac.Equal(got.HMAC.Bytes(), fakeOut(salt[:])) {
		t.Fatalf("device %+v", got.Device)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	if s := string(calls); !strings.Contains(s, "/dev/hidraw8") || !strings.Contains(s, "/dev/hidraw7") {
		t.Fatalf("calls:\n%s", s)
	}
}

// The same for a credential ID slot.
func TestCLIHMACSecretAnyKey(t *testing.T) {
	c, _ := newFakeCLI(t, "assert-wait", "token")
	salt := PRFSalt([]byte("slot input"))
	start := time.Now()
	out, err := c.HMACSecret(ctx(t), AssertRequest{RPID: "keyer:", CredID: []byte("cred-ok"), Salt: salt})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Destroy()
	if d := time.Since(start); d > 15*time.Second || !hmac.Equal(out.Bytes(), fakeOut(salt[:])) {
		t.Fatalf("answer after %v", d)
	}
}

// Both keys answer; Accept takes the answer of the enrolled one, even when
// the other answers first. Without Accept the first answer wins.
func TestCLIDiscoverAcceptPicks(t *testing.T) {
	c, _ := newFakeCLI(t, "assert-rk-both", "token")
	want := fakeUserID(0)
	got, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:", Accept: func(uid []byte) bool { return string(uid) == string(want) }})
	if err != nil {
		t.Fatal(err)
	}
	if got.Device.Path != "/dev/hidraw7" || string(got.UserID) != string(want) {
		t.Fatalf("answer of %s", got.Device.Path)
	}
	got.Destroy()
	got, err = c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:", Accept: func([]byte) bool { return false }})
	if !errors.Is(err, ErrNotAccepted) || got.HMAC != nil {
		t.Fatalf("no key accepted: %v", err)
	}
	got, err = c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:"})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Destroy()
	if got.Device.Path != "/dev/hidraw8" {
		t.Fatalf("without Accept: answer of %s", got.Device.Path)
	}
}

// A fingerprint miss on the touched key decides the request for all keys:
// the caller repeats it, nobody waits for the untouched key.
func TestCLIDiscoverMissEnds(t *testing.T) {
	c, _ := newFakeCLI(t, "assert-rk-miss", "token")
	start := time.Now()
	_, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:"})
	if !FingerprintMiss(err) {
		t.Fatalf("miss: %v", err)
	}
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("miss after %v", d)
	}
}

// A busy key is skipped; the other answers.
func TestCLIDiscoverBusySkipped(t *testing.T) {
	c, _ := newFakeCLI(t, "assert-rk-busy", "token")
	got, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:"})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Destroy()
	if got.Device.Path != "/dev/hidraw7" {
		t.Fatalf("answer of %s", got.Device.Path)
	}
	if !errors.Is(ParseError([]byte("FIDO_ERR_CHANNEL_BUSY")), ErrBusy) {
		t.Fatal("CHANNEL_BUSY is not ErrBusy")
	}
}

// With PIN the keys are asked in turn: the tool reads the PIN from the
// terminal, two tools at once would share it.
func TestCLIDiscoverPINInTurn(t *testing.T) {
	c, dir := newFakeCLI(t, "assert-rk", "token")
	got, err := c.Discover(ctx(t), DiscoverRequest{RPID: "keyer:", PIN: true})
	if err != nil {
		t.Fatal(err)
	}
	got.Destroy()
	calls, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	s := string(calls)
	i8, i7 := strings.Index(s, "/dev/hidraw8"), strings.Index(s, "/dev/hidraw7")
	if i8 < 0 || i7 < 0 || i8 > i7 {
		t.Fatalf("calls:\n%s", s)
	}
}

func TestRankErrors(t *testing.T) {
	blocked := &Error{Code: "FIDO_ERR_UV_BLOCKED", Err: ErrUVBlocked}
	cases := []struct {
		errs []error
		want error
	}{
		{nil, ErrNoDevice},
		{[]error{ErrNoCredentials, ErrNotAccepted}, ErrNotAccepted},
		{[]error{ErrNoCredentials, ErrTimeout}, ErrTimeout},
		{[]error{ErrTimeout, blocked}, ErrUVBlocked},
		{[]error{ErrNoDevice, ErrBusy}, ErrBusy},
	}
	for _, c := range cases {
		if got := rankErrors(c.errs); !errors.Is(got, c.want) {
			t.Errorf("%v: %v, want %v", c.errs, got, c.want)
		}
	}
}
