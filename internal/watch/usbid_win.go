package watch

import (
	"strings"

	"github.com/spasontis/keyer/internal/config"
)

// Device interface classes used to find the key: HID (FIDO runs over HID)
// and the whole USB device (composite key). Values from hidclass.h and
// usbiodef.h.
const (
	guidHIDText       = "{4D1E55B2-F16F-11CF-88CB-001111000030}"
	guidUSBDeviceText = "{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
)

// ParseInterfaceID extracts VID and PID from a device interface path
// Windows:
//
//	\\?\HID#VID_1050&PID_0407&MI_01#7&1a2b3c&0&0000#{4d1e55b2-...}
//	\\?\USB#VID_1050&PID_0407#0001#{a5dcbf10-...}
//
// Case-insensitive. Without both VID_xxxx and PID_xxxx in the first segment
// after the enumerator it returns false.
func ParseInterfaceID(path string) (config.USBID, bool) {
	p := strings.ToUpper(path)
	p = strings.TrimPrefix(p, `\\?\`)
	p = strings.TrimPrefix(p, `\??\`)
	segs := strings.Split(p, "#")
	if len(segs) < 2 {
		return config.USBID{}, false
	}
	var vid, pid uint16
	var okV, okP bool
	for _, part := range strings.Split(segs[1], "&") {
		switch {
		case strings.HasPrefix(part, "VID_") && !okV:
			vid, okV = hex4(part[4:])
		case strings.HasPrefix(part, "PID_") && !okP:
			pid, okP = hex4(part[4:])
		}
	}
	if !okV || !okP {
		return config.USBID{}, false
	}
	return config.USBID{VID: vid, PID: pid}, true
}

// hex4 accepts exactly four hexadecimal digits.
func hex4(s string) (uint16, bool) {
	if len(s) != 4 {
		return 0, false
	}
	var v uint16
	for i := 0; i < 4; i++ {
		c := s[i]
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		default:
			return 0, false
		}
		v = v<<4 | uint16(d)
	}
	return v, true
}

// AnyListed reports whether the interface paths include a listed device.
func AnyListed(paths []string, ids []config.USBID) bool {
	for _, p := range paths {
		id, ok := ParseInterfaceID(p)
		if !ok {
			continue
		}
		for _, x := range ids {
			if x == id {
				return true
			}
		}
	}
	return false
}
