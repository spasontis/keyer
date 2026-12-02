package platform

import (
	"strings"
	"testing"
)

func TestSelfFindingUserOwned(t *testing.T) {
	// The test binary is in a temporary directory owned by the user.
	f := selfFinding()
	if f.Err == nil || !strings.Contains(f.Err.Error(), "owned by root") {
		t.Fatalf("%+v", f)
	}
}
