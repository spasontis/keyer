package secret

import "testing"

// Hardening is applied to the test process and verified by reading the DACL.
func TestWindowsHardener(t *testing.T) {
	if err := (WindowsHardener{}).Harden(); err != nil {
		t.Fatal(err)
	}
	if err := verifyProcessDACL(); err != nil {
		t.Fatal(err)
	}
	// Repeated call: keyer check and keyer open apply hardening every time.
	if err := (WindowsHardener{}).Harden(); err != nil {
		t.Fatalf("second call: %v", err)
	}
}

func TestDangerousMask(t *testing.T) {
	if userProcessAccess&DangerousProcessAccess != 0 || serviceProcessAccess&DangerousProcessAccess != 0 {
		t.Fatal("dangerous access rights granted to the user or services")
	}
}
