package fido

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spasontis/keyer/internal/config"
)

// HRESULT codes returned by webauthn.dll (winerror.h).
const (
	hrNTENotFound         = 0x80090011
	hrNTEInvalidParameter = 0x80090027
	hrNTENotSupported     = 0x80090029
	hrNTEDeviceNotFound   = 0x80090035
	hrNTEUserCancelled    = 0x80090036
	hrEInvalidArg         = 0x80070057
	hrCancelled           = 0x800704C7 // HRESULT_FROM_WIN32(ERROR_CANCELLED)
	hrTimeout             = 0x800705B4 // HRESULT_FROM_WIN32(ERROR_TIMEOUT)
)

// HResultError maps a webauthn.dll HRESULT to a package error. name is the
// error name from WebAuthNGetErrorName ("NotAllowedError" and similar) and may
// be empty. Windows folds cancel, timeout and a foreign key into
// NotAllowedError, so that response is ErrDenied, not ErrNoCredentials:
// slot iteration stops on it.
func HResultError(hr uint32, name string) error {
	code := fmt.Sprintf("HRESULT 0x%08X", hr)
	if name != "" {
		code += " " + name
	}
	var e error
	switch hr {
	case hrNTENotFound:
		e = ErrNoCredentials
	case hrNTEDeviceNotFound:
		e = ErrNoDevice
	case hrNTEUserCancelled, hrCancelled:
		e = ErrDenied
	case hrTimeout:
		e = ErrTimeout
	case hrNTENotSupported:
		e = ErrUnsupported
	case hrNTEInvalidParameter, hrEInvalidArg:
		e = ErrProtocol
	default:
		switch name {
		case "NotAllowedError", "AbortError":
			e = ErrDenied
		case "NotSupportedError":
			e = ErrUnsupported
		case "TimeoutError":
			e = ErrTimeout
		default:
			e = ErrProtocol
		}
	}
	return &Error{Code: code, Err: e}
}

// ClientDataJSON builds clientDataJSON for webauthn.dll. Windows hashes it
// itself; Keyer does not verify the assertion signature and needs only the
// hmac-secret output, so a random challenge is sufficient.
func ClientDataJSON(rpID string, challenge []byte) ([]byte, error) {
	if err := validRPID(rpID); err != nil {
		return nil, err
	}
	if len(challenge) < 16 {
		return nil, fmt.Errorf("challenge shorter than 16 bytes")
	}
	return json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{
		Type:      "webauthn.get",
		Challenge: base64.RawURLEncoding.EncodeToString(challenge),
		Origin:    rpID,
	})
}

// ParseHIDPath extracts VID and PID from a HID interface path:
// \\?\HID#VID_1050&PID_0407&MI_01#...#{4d1e55b2-...}.
func ParseHIDPath(path string) (vid, pid uint16, ok bool) {
	p := strings.ToUpper(path)
	p = strings.TrimPrefix(p, `\\?\`)
	segs := strings.Split(p, "#")
	if len(segs) < 2 || segs[0] != "HID" {
		return 0, 0, false
	}
	var okV, okP bool
	for _, part := range strings.Split(segs[1], "&") {
		switch {
		case strings.HasPrefix(part, "VID_") && !okV:
			vid, okV = hex16(part[4:])
		case strings.HasPrefix(part, "PID_") && !okP:
			pid, okP = hex16(part[4:])
		}
	}
	return vid, pid, okV && okP
}

func hex16(s string) (uint16, bool) {
	if len(s) != 4 {
		return 0, false
	}
	var v uint16
	for i := 0; i < 4; i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | uint16(c-'0')
		case c >= 'A' && c <= 'F':
			v = v<<4 | uint16(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

// FilterHIDDevices returns HID devices from the device list, without
// duplicate paths. Empty ids means all.
func FilterHIDDevices(paths []string, ids []config.USBID) []Device {
	var out []Device
	seen := map[string]bool{}
	for _, p := range paths {
		vid, pid, ok := ParseHIDPath(p)
		if !ok || seen[strings.ToUpper(p)] {
			continue
		}
		if !listed(ids, vid, pid) {
			continue
		}
		seen[strings.ToUpper(p)] = true
		out = append(out, Device{Path: p, VID: vid, PID: pid})
	}
	return out
}
