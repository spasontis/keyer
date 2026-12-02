package platform

import (
	"os"
	"strings"
	"testing"
)

func TestSelfFindingUserOwned(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("run as root: the test binary may be owned by root")
	}
	// The test binary is in a temporary directory owned by the user.
	f := selfFinding()
	if f.Err == nil || !strings.Contains(f.Err.Error(), "owned by root") {
		t.Fatalf("%+v", f)
	}
}
