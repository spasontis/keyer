//go:build darwin

package vault

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// Shortened hdiutil info -plist output: the vault at its mount point, a second
// image without a mount point.
const infoSample = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>framework</key>
	<string>671.100.2</string>
	<key>images</key>
	<array>
		<dict>
			<key>autodiskmount</key>
			<true/>
			<key>image-alias</key>
			<data>
			AAAAAAEAAgAA
			</data>
			<key>image-encrypted</key>
			<true/>
			<key>image-path</key>
			<string>/Users/example/Library/Application Support/keyer/work/cipher.sparsebundle</string>
			<key>owner-uid</key>
			<integer>501</integer>
			<key>removable</key>
			<false/>
			<key>system-entities</key>
			<array>
				<dict>
					<key>content-hint</key>
					<string>GUID_partition_scheme</string>
					<key>dev-entry</key>
					<string>/dev/disk4</string>
					<key>potentially-mountable</key>
					<false/>
				</dict>
				<dict>
					<key>content-hint</key>
					<string>Apple_APFS</string>
					<key>dev-entry</key>
					<string>/dev/disk4s1</string>
				</dict>
				<dict>
					<key>content-hint</key>
					<string>41504653-0000-11AA-AA11-00306543ECAC</string>
					<key>dev-entry</key>
					<string>/dev/disk5s1</string>
					<key>mount-point</key>
					<string>/Users/example/Library/Application Support/keyer/work/mnt</string>
					<key>volume-kind</key>
					<string>apfs</string>
				</dict>
			</array>
		</dict>
		<dict>
			<key>image-path</key>
			<string>/Users/example/Downloads/Exämple.dmg</string>
			<key>system-entities</key>
			<array>
				<dict>
					<key>dev-entry</key>
					<string>/dev/disk6</string>
				</dict>
			</array>
		</dict>
	</array>
	<key>revision</key>
	<string>671.100.2</string>
</dict>
</plist>
`

const (
	sBundle = "/Users/example/Library/Application Support/keyer/work/cipher.sparsebundle"
	sMount  = "/Users/example/Library/Application Support/keyer/work/mnt"
)

func ident(p string) string { return filepath.Clean(p) }

func TestParseInfo(t *testing.T) {
	v, err := ParsePlist(strings.NewReader(infoSample))
	if err != nil {
		t.Fatal(err)
	}
	imgs, err := ParseInfo(v)
	if err != nil {
		t.Fatal(err)
	}
	if len(imgs) != 2 {
		t.Fatalf("%+v", imgs)
	}
	if imgs[0].Path != sBundle || imgs[0].Disk != "/dev/disk4" || len(imgs[0].Mounts) != 1 || imgs[0].Mounts[0] != sMount {
		t.Fatalf("%+v", imgs[0])
	}
	if imgs[1].Disk != "/dev/disk6" || len(imgs[1].Mounts) != 0 {
		t.Fatalf("%+v", imgs[1])
	}
	m := MatchImages(imgs, sBundle, sMount, ident)
	if len(m) != 1 || m[0].Disk != "/dev/disk4" || !m[0].MountedAt(sMount, ident) {
		t.Fatalf("vault: %+v", m)
	}
	// Match by mount point only: the image was renamed or moved.
	if m := MatchImages(imgs, "/elsewhere/cipher.sparsebundle", sMount, ident); len(m) != 1 {
		t.Fatalf("by mount point: %+v", m)
	}
	if m := MatchImages(imgs, "/other/cipher.sparsebundle", "/other/mnt", ident); len(m) != 0 {
		t.Fatalf("foreign: %+v", m)
	}
	if !imgs[0].Encrypted || imgs[1].Encrypted {
		t.Fatalf("image-encrypted: %v %v", imgs[0].Encrypted, imgs[1].Encrypted)
	}
	if d := imgs[0].DevAt(sMount, ident); d != "/dev/disk5s1" {
		t.Fatalf("device at the mount point: %q", d)
	}
	if d := imgs[0].DevAt("/elsewhere", ident); d != "" {
		t.Fatalf("device elsewhere: %q", d)
	}
}

func TestImageCheckOwn(t *testing.T) {
	own := Image{Path: sBundle, Disk: "/dev/disk4", Mounts: []string{sMount}, Encrypted: true}
	if err := own.CheckOwn(sBundle, ident); err != nil {
		t.Fatalf("own image: %v", err)
	}
	// hdiutil attaches an unencrypted image whatever -stdinpass gives, and
	// the .keyer-id label is public: either case would pass as the vault.
	plain := own
	plain.Encrypted = false
	if err := plain.CheckOwn(sBundle, ident); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatalf("unencrypted: %v", err)
	}
	foreign := own
	foreign.Path = "/Users/example/Downloads/other.sparsebundle"
	if err := foreign.CheckOwn(sBundle, ident); err == nil || !strings.Contains(err.Error(), "foreign disk image") {
		t.Fatalf("foreign: %v", err)
	}
}

func TestParsePlistValues(t *testing.T) {
	v, err := ParsePlist(strings.NewReader(`<plist><dict><key>a</key><integer>-3</integer><key>b</key><array><false/><string>x</string></array><key>c</key><data>AQI=</data></dict></plist>`))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["a"].(int64) != -3 || m["b"].([]any)[0].(bool) || m["b"].([]any)[1].(string) != "x" || !bytes.Equal(m["c"].([]byte), []byte{1, 2}) {
		t.Fatalf("%#v", m)
	}
}

func TestParsePlistRejects(t *testing.T) {
	deep := "<plist>" + strings.Repeat("<array>", 40) + strings.Repeat("</array>", 40) + "</plist>"
	for _, bad := range []string{
		"",
		"<html/>",
		"<plist></plist>",
		"<plist><dict><string>x</string></dict></plist>",
		"<plist><dict><key>a</key></dict></plist>",
		"<plist><integer>x</integer></plist>",
		"<plist><unknown/></plist>",
		"<plist><dict><key>a</key>",
		deep,
	} {
		if _, err := ParsePlist(strings.NewReader(bad)); !errors.Is(err, ErrPlist) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, bad := range []any{
		"x",
		map[string]any{"images": "x"},
		map[string]any{"images": []any{"x"}},
		map[string]any{"images": []any{map[string]any{"image-path": "/a"}}},
	} {
		if _, err := ParseInfo(bad); !errors.Is(err, ErrPlist) {
			t.Errorf("%#v: %v", bad, err)
		}
	}
	if imgs, err := ParseInfo(map[string]any{}); err != nil || len(imgs) != 0 {
		t.Fatal("no images")
	}
}

func TestHdiutilArgs(t *testing.T) {
	c := strings.Join(CreateArgs("/r/cipher.sparsebundle", "keyer-work", 501, 20), " ")
	for _, want := range []string{"-type SPARSEBUNDLE", "-fs APFS", "-encryption AES-256", "-stdinpass", "-uid 501", "-gid 20", "-mode 0700", "-volname keyer-work"} {
		if !strings.Contains(c, want) {
			t.Errorf("create without %q: %s", want, c)
		}
	}
	a := strings.Join(AttachArgs("/r/cipher.sparsebundle", "/r/mnt"), " ")
	for _, want := range []string{"-stdinpass", "-nobrowse", "-noautoopen", "-owners on", "-mountpoint /r/mnt"} {
		if !strings.Contains(a, want) {
			t.Errorf("attach without %q: %s", want, a)
		}
	}
	if got := strings.Join(DetachArgs("/dev/disk4", true), " "); got != "detach -quiet -force /dev/disk4" {
		t.Fatal(got)
	}
	if got := strings.Join(DetachArgs("/dev/disk4", false), " "); got != "detach -quiet /dev/disk4" {
		t.Fatal(got)
	}
}

func TestStdinPass(t *testing.T) {
	dst := make([]byte, 8)
	n, err := StdinPass(dst, []byte("abc"))
	if err != nil || n != 4 || !bytes.Equal(dst[:n], []byte("abc\x00")) {
		t.Fatalf("%d %q %v", n, dst[:n], err)
	}
	for _, bad := range [][]byte{nil, []byte("a\x00b"), []byte("too-long-password")} {
		if _, err := StdinPass(dst, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
