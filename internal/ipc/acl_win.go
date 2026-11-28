package ipc

import "fmt"

// ACE — a parsed DACL entry.
type ACE struct {
	Type  uint8
	Flags uint8
	Mask  uint32
	SID   string
}

// ACE types and flags (winnt.h).
const (
	aceAccessAllowed = 0
	aceAccessDenied  = 1
	aceInheritOnly   = 0x08
)

// Well-known SIDs the socket directory may be open to: SYSTEM,
// administrators (outside the threat model) and OWNER RIGHTS.
const (
	SIDSystem      = "S-1-5-18"
	SIDAdmins      = "S-1-5-32-544"
	SIDOwnerRights = "S-1-3-4"
)

// CheckDirACEs — the directory is open only to the user, SYSTEM,
// administrators and OWNER RIGHTS. An inherit-only ACE does not apply to the
// directory itself. Deny ACEs do not widen access. An ACE
// of another type (object, conditional) is not parsed and causes a refusal.
func CheckDirACEs(aces []ACE, user string) error {
	if user == "" {
		return fmt.Errorf("user SID is empty")
	}
	allowed := map[string]bool{user: true, SIDSystem: true, SIDAdmins: true, SIDOwnerRights: true}
	for i, a := range aces {
		if a.Flags&aceInheritOnly != 0 {
			continue
		}
		switch a.Type {
		case aceAccessDenied:
			continue
		case aceAccessAllowed:
			if a.Mask != 0 && !allowed[a.SID] {
				return fmt.Errorf("directory open to %s (ACE %d, mask 0x%08X)", a.SID, i, a.Mask)
			}
		default:
			return fmt.Errorf("ACE %d of type %d not parsed", i, a.Type)
		}
	}
	return nil
}
