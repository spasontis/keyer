//go:build darwin

package watch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spasontis/keyer/internal/config"
)

// Abbreviated ioreg -r -c IOUSBHostDevice -l output: a hub, a YubiKey with
// a child interface, a keyboard.
const iorSample = `+-o USB2.1 Hub@01100000  <class IOUSBHostDevice, id 0x100000a01, registered, matched, active, busy 0 (2 ms), retain 30>
  | {
  |   "sessionID" = 1203944212
  |   "idProduct" = 1552
  |   "USB Product Name" = "USB2.1 Hub"
  |   "idVendor" = 3141
  | }
  |
  +-o YubiKey OTP+FIDO+CCID@01110000  <class IOUSBHostDevice, id 0x100000a22, registered, matched, active, busy 0 (1 ms), retain 26>
    | {
    |   "idProduct" = 1031
    |   "USB Product Name" = "YubiKey OTP+FIDO+CCID"
    |   "idVendor" = 4176
    |   "kUSBSerialNumberString" = ""
    | }
    |
    +-o IOUSBHostInterface@0  <class IOUSBHostInterface, id 0x100000a30, registered, matched, active, busy 0 (0 ms), retain 7>
        {
          "idProduct" = 1031
          "bInterfaceClass" = 3
          "idVendor" = 4176
        }

+-o Keyboard@02100000  <class IOUSBHostDevice, id 0x100000b01, registered, matched, active, busy 0 (0 ms), retain 20>
  | {
  |   "idProduct" = 0x0250
  |   "idVendor" = 0x05ac
  | }
`

func TestParseIOReg(t *testing.T) {
	got, err := ParseIOReg([]byte(iorSample))
	if err != nil {
		t.Fatal(err)
	}
	// The YubiKey interface (IOUSBHostInterface) is not a separate device.
	want := []config.USBID{{VID: 3141, PID: 1552}, {VID: 4176, PID: 1031}, {VID: 0x05ac, PID: 0x0250}}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%d: %v", i, got[i])
		}
	}
	yk := []config.USBID{{VID: 0x1050, PID: 0x0407}}
	if !AnyMatch(got, yk) {
		t.Fatal("YubiKey 1050:0407 not found")
	}
	// 1050:0407 is in the default list.
	if !AnyMatch(got, config.DefaultUSBIDs) {
		t.Fatal("YubiKey 1050:0407 from the default list not found")
	}
	// A key with a child interface counts as one; two keys count as two.
	if n := CountMatch(got, yk); n != 1 {
		t.Fatalf("keys 1050:0407: %d, want 1", n)
	}
	two, err := ParseIOReg([]byte(iorSample + strings.Replace(iorSample[strings.Index(iorSample, "  +-o YubiKey"):], "@01110000", "@01120000", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if n := CountMatch(two, yk); n != 2 {
		t.Fatalf("two keys: %d", n)
	}
}

func TestParseIORegEdge(t *testing.T) {
	if ids, err := ParseIOReg(nil); err != nil || len(ids) != 0 {
		t.Fatalf("empty output: %v %v", ids, err)
	}
	if _, err := ParseIOReg([]byte("+-o X  <class IOUSBHostDevice>\n  | {\n  | }\n")); !errors.Is(err, ErrIOReg) {
		t.Fatalf("object without properties: %v", err)
	}
	if _, err := ParseIOReg([]byte("  |   \"idVendor\" = 4176\n")); !errors.Is(err, ErrIOReg) {
		t.Fatalf("property before object: %v", err)
	}
	if _, err := ParseIOReg([]byte("+-o X\n  |   \"idVendor\" = 99999\n")); !errors.Is(err, ErrIOReg) {
		t.Fatalf("overflow: %v", err)
	}
}

func fakeIOReg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ioreg")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIORegPresence(t *testing.T) {
	ctx := context.Background()
	in := fakeIOReg(t, "cat <<'X'\n+-o YubiKey@1\n  |   \"idProduct\" = 1030\n  |   \"idVendor\" = 4176\nX\n")
	ok, err := IORegPresence{Path: in}.Present(ctx, config.DefaultUSBIDs)
	if err != nil || !ok {
		t.Fatalf("inserted: %v %v", ok, err)
	}
	out := fakeIOReg(t, "exit 0\n")
	ok, err = IORegPresence{Path: out}.Present(ctx, config.DefaultUSBIDs)
	if err != nil || ok {
		t.Fatalf("removed: %v %v", ok, err)
	}
	bad := fakeIOReg(t, "exit 3\n")
	if _, err := (IORegPresence{Path: bad}).Present(ctx, config.DefaultUSBIDs); err == nil {
		t.Fatal("ioreg failure returned no error")
	}
	if _, err := (IORegPresence{Path: "ioreg"}).Present(ctx, config.DefaultUSBIDs); err == nil {
		t.Fatal("relative path accepted")
	}
}
