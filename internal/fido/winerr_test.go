package fido

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/spasontis/keyer/internal/config"
)

func TestHResultError(t *testing.T) {
	cases := []struct {
		hr   uint32
		name string
		want error
	}{
		{hrNTENotFound, "", ErrNoCredentials},
		{hrNTEDeviceNotFound, "", ErrNoDevice},
		{hrNTEUserCancelled, "NotAllowedError", ErrDenied},
		{hrCancelled, "", ErrDenied},
		{hrTimeout, "", ErrTimeout},
		{hrNTENotSupported, "", ErrUnsupported},
		{hrNTEInvalidParameter, "", ErrProtocol},
		{hrEInvalidArg, "", ErrProtocol},
		{0x80004005, "NotAllowedError", ErrDenied},
		{0x80004005, "NotSupportedError", ErrUnsupported},
		{0x80004005, "TimeoutError", ErrTimeout},
		{0x80004005, "UnknownError", ErrProtocol},
		{0x80004005, "", ErrProtocol},
	}
	for _, c := range cases {
		err := HResultError(c.hr, c.name)
		if !errors.Is(err, c.want) {
			t.Errorf("0x%08X %q: %v, want %v", c.hr, c.name, err, c.want)
		}
		var fe *Error
		if !errors.As(err, &fe) || !strings.HasPrefix(fe.Code, "HRESULT 0x") {
			t.Errorf("0x%08X: code not recorded: %v", c.hr, err)
		}
	}
	// NotAllowedError must not trigger trying the next slot.
	if Fallback(HResultError(hrNTEUserCancelled, "NotAllowedError")) {
		t.Fatal("cancel on the key triggered slot iteration")
	}
	if !Fallback(HResultError(hrNTENotFound, "")) {
		t.Fatal("no credential: slot iteration must continue")
	}
}

func TestClientDataJSON(t *testing.T) {
	ch := make([]byte, 32)
	for i := range ch {
		ch[i] = byte(i)
	}
	b, err := ClientDataJSON("keyer:", ch)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v["type"] != "webauthn.get" || v["origin"] != "keyer:" || v["challenge"] != "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" {
		t.Fatalf("clientDataJSON: %s", b)
	}
	if _, err := ClientDataJSON("keyer:", ch[:8]); err == nil {
		t.Fatal("short challenge accepted")
	}
	if _, err := ClientDataJSON("", ch); err == nil {
		t.Fatal("empty RP ID accepted")
	}
	if _, err := ClientDataJSON("a\x00b", ch); err == nil {
		t.Fatal("RP ID with NUL accepted")
	}
}

func TestFilterHIDDevices(t *testing.T) {
	paths := []string{
		`\\?\HID#VID_1050&PID_0407&MI_01#7&1&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}`,
		`\\?\hid#vid_1050&pid_0407&mi_01#7&1&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}`,
		`\\?\HID#VID_046D&PID_C52B&MI_00#8&2&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}`,
		`\\?\USB#VID_1050&PID_0407#0001#{a5dcbf10-6530-11d2-901f-00c04fb951ed}`,
		`garbage`,
	}
	got := FilterHIDDevices(paths, config.DefaultUSBIDs)
	if len(got) != 1 || got[0].VID != 0x1050 || got[0].PID != 0x0407 {
		t.Fatalf("%+v", got)
	}
	if other := FilterHIDDevices(paths, []config.USBID{{VID: 0x1050, PID: 0x0406}}); len(other) != 0 {
		t.Fatalf("product not in the list: %+v", other)
	}
	if mouse := FilterHIDDevices(paths, []config.USBID{{VID: 0x046d, PID: 0xc52b}}); len(mouse) != 1 || mouse[0].PID != 0xc52b {
		t.Fatalf("custom list: %+v", mouse)
	}
	all := FilterHIDDevices(paths, nil)
	if len(all) != 2 {
		t.Fatalf("no filter: %+v", all)
	}
}
