package ipc

import "testing"

func TestCheckDirACEs(t *testing.T) {
	const user = "S-1-5-21-1-2-3-1001"
	ok := []ACE{
		{Type: 0, Mask: 0x1F01FF, SID: SIDSystem},
		{Type: 0, Mask: 0x1F01FF, SID: SIDAdmins},
		{Type: 0, Mask: 0x1F01FF, SID: user},
		{Type: 0, Flags: 0x08 | 0x03, Mask: 0x10000000, SID: "S-1-3-0"}, // CREATOR OWNER, inherit only
		{Type: 1, Mask: 0x1F01FF, SID: "S-1-1-0"},                       // deny everyone
	}
	if err := CheckDirACEs(ok, user); err != nil {
		t.Fatal(err)
	}
	bad := [][]ACE{
		{{Type: 0, Mask: 0x1200A9, SID: "S-1-5-32-545"}},        // Users
		{{Type: 0, Mask: 0x1200A9, SID: "S-1-1-0"}},             // Everyone
		{{Type: 0, Mask: 0x1F01FF, SID: "S-1-5-11"}},            // Authenticated Users
		{{Type: 0, Mask: 0x1F01FF, SID: "S-1-5-21-1-2-3-1002"}}, // another user
		{{Type: 5, Mask: 0x1F01FF, SID: user}},                  // object ACE
	}
	for i, b := range bad {
		if err := CheckDirACEs(append(append([]ACE(nil), ok...), b...), user); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if err := CheckDirACEs([]ACE{{Type: 0, Mask: 0, SID: "S-1-1-0"}}, user); err != nil {
		t.Fatalf("ACE without rights: %v", err)
	}
	if err := CheckDirACEs(nil, ""); err == nil {
		t.Fatal("empty user SID accepted")
	}
}
