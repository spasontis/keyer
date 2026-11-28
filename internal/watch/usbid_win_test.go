package watch

import (
	"testing"

	"github.com/spasontis/keyer/internal/config"
)

func TestParseInterfaceID(t *testing.T) {
	cases := []struct {
		path string
		want config.USBID
		ok   bool
	}{
		{`\\?\HID#VID_1050&PID_0407&MI_01#7&1a2b3c&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}`, config.USBID{VID: 0x1050, PID: 0x0407}, true},
		{`\\?\hid#vid_1050&pid_0402#7&1a2b3c&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}`, config.USBID{VID: 0x1050, PID: 0x0402}, true},
		{`\\?\USB#VID_1050&PID_0406#0001#{a5dcbf10-6530-11d2-901f-00c04fb951ed}`, config.USBID{VID: 0x1050, PID: 0x0406}, true},
		{`\??\USB#VID_1050&PID_0406#0001#{a5dcbf10-6530-11d2-901f-00c04fb951ed}`, config.USBID{VID: 0x1050, PID: 0x0406}, true},
		// Bluetooth HID: a different vendor notation.
		{`\\?\HID#{00001124-0000-1000-8000-00805f9b34fb}_VID&0002046d_PID&b023#9&1#{4d1e55b2-f16f-11cf-88cb-001111000030}`, config.USBID{}, false},
		{`\\?\HID#VID_105&PID_0407#x`, config.USBID{}, false},
		{`\\?\HID#VID_10G0&PID_0407#x`, config.USBID{}, false},
		{`\\?\HID#PID_0407#x`, config.USBID{}, false},
		{`VID_1050&PID_0407`, config.USBID{}, false},
		{``, config.USBID{}, false},
		// A VID in the third segment does not count.
		{`\\?\ROOT#SYSTEM#VID_1050&PID_0407`, config.USBID{}, false},
	}
	for _, c := range cases {
		got, ok := ParseInterfaceID(c.path)
		if ok != c.ok || got != c.want {
			t.Errorf("%q: %v %v, want %v %v", c.path, got, ok, c.want, c.ok)
		}
	}
}

func TestAnyListed(t *testing.T) {
	ids := []config.USBID{{VID: 0x1050, PID: 0x0402}, {VID: 0x1050, PID: 0x0406}}
	other := `\\?\HID#VID_046D&PID_C52B&MI_00#x#{4d1e55b2-f16f-11cf-88cb-001111000030}`
	key := `\\?\USB#VID_1050&PID_0406#0001#{a5dcbf10-6530-11d2-901f-00c04fb951ed}`
	if AnyListed([]string{other}, ids) {
		t.Fatal("foreign device accepted as key")
	}
	if !AnyListed([]string{other, key}, ids) {
		t.Fatal("key not found")
	}
	if AnyListed([]string{key}, []config.USBID{{VID: 0x1050, PID: 0x0407}}) {
		t.Fatal("unlisted key accepted")
	}
	if AnyListed(nil, ids) {
		t.Fatal("empty list accepted")
	}
}
