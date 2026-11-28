package watch

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/spasontis/keyer/internal/config"
)

func sysDev(t *testing.T, root, name, vid, pid string) {
	t.Helper()
	d := filepath.Join(root, name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if vid != "" {
		os.WriteFile(filepath.Join(d, "idVendor"), []byte(vid+"\n"), 0o600)
	}
	if pid != "" {
		os.WriteFile(filepath.Join(d, "idProduct"), []byte(pid+"\n"), 0o600)
	}
}

func TestSysfsPresent(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	sysDev(t, root, "1-0:1.0", "", "") // interface, no files
	sysDev(t, root, "usb1", "1d6b", "0002")
	s := Sysfs{Root: root}
	ids := config.DefaultUSBIDs
	if ok, err := s.Present(ctx, ids); err != nil || ok {
		t.Fatalf("without key: %v %v", ok, err)
	}
	sysDev(t, root, "1-3", "1050", "0406")
	if ok, err := s.Present(ctx, ids); err != nil || !ok {
		t.Fatalf("with key: %v %v", ok, err)
	}
	if ok, err := s.Present(ctx, []config.USBID{{VID: 0x1050, PID: 0x0407}}); err != nil || ok {
		t.Fatalf("other PID: %v %v", ok, err)
	}
}

func TestSysfsFailClosed(t *testing.T) {
	ctx := context.Background()
	if _, err := (Sysfs{Root: filepath.Join(t.TempDir(), "missing")}).Present(ctx, config.DefaultUSBIDs); err == nil {
		t.Fatal("missing directory returned no error")
	}
	root := t.TempDir()
	sysDev(t, root, "1-3", "10x0", "0406")
	if _, err := (Sysfs{Root: root}).Present(ctx, config.DefaultUSBIDs); err == nil {
		t.Fatal("unparsed idVendor accepted")
	}
	if _, err := (Sysfs{Root: t.TempDir()}).Present(ctx, nil); err == nil {
		t.Fatal("empty list accepted")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	root2 := t.TempDir()
	sysDev(t, root2, "1-3", "1050", "0406")
	if _, err := (Sysfs{Root: root2}).Present(cctx, config.DefaultUSBIDs); err == nil {
		t.Fatal("canceled poll returned no error")
	}
}

// The real sysfs is read without error (read only; key presence is not
// checked).
func TestSysfsReal(t *testing.T) {
	if _, err := os.Stat(SysfsDevices); err != nil {
		t.Skip("no sysfs")
	}
	if _, err := (Sysfs{}).Present(context.Background(), config.DefaultUSBIDs); err != nil {
		t.Fatal(err)
	}
}
