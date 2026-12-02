//go:build darwin

package vault

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Parsing of hdiutil -plist output and hdiutil arguments. Functions in this
// file do not call the OS.

// ErrPlist means the hdiutil output was not parsed.
var ErrPlist = errors.New("hdiutil plist not parsed")

const (
	maxPlistDepth = 32
	maxPlistSize  = 8 << 20
)

// ParsePlist parses an XML plist into Go values: dict is map[string]any,
// array is []any, string, date and real are string, integer is int64, true and
// false are bool, data is []byte.
func ParsePlist(r io.Reader) (any, error) {
	d := xml.NewDecoder(io.LimitReader(r, maxPlistSize))
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPlist, err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if se.Name.Local != "plist" {
			return nil, fmt.Errorf("%w: root %q", ErrPlist, se.Name.Local)
		}
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrPlist, err)
			}
			switch t := tok.(type) {
			case xml.StartElement:
				return plistValue(d, t, 0)
			case xml.EndElement:
				return nil, fmt.Errorf("%w: empty plist", ErrPlist)
			}
		}
	}
}

func plistText(d *xml.Decoder) (string, error) {
	var b strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("nested element %q in text", t.Name.Local)
		}
	}
}

func plistValue(d *xml.Decoder, se xml.StartElement, depth int) (any, error) {
	if depth > maxPlistDepth {
		return nil, fmt.Errorf("%w: nesting deeper than %d", ErrPlist, maxPlistDepth)
	}
	wrap := func(err error) error { return fmt.Errorf("%w: %s: %v", ErrPlist, se.Name.Local, err) }
	switch se.Name.Local {
	case "dict":
		m := map[string]any{}
		var key *string
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, wrap(err)
			}
			switch t := tok.(type) {
			case xml.EndElement:
				if key != nil {
					return nil, wrap(fmt.Errorf("key %q without a value", *key))
				}
				return m, nil
			case xml.StartElement:
				if key == nil {
					if t.Name.Local != "key" {
						return nil, wrap(fmt.Errorf("expected key, got %q", t.Name.Local))
					}
					k, err := plistText(d)
					if err != nil {
						return nil, wrap(err)
					}
					key = &k
					continue
				}
				v, err := plistValue(d, t, depth+1)
				if err != nil {
					return nil, err
				}
				m[*key] = v
				key = nil
			}
		}
	case "array":
		var a []any
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, wrap(err)
			}
			switch t := tok.(type) {
			case xml.EndElement:
				return a, nil
			case xml.StartElement:
				v, err := plistValue(d, t, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
		}
	case "string", "date", "real":
		s, err := plistText(d)
		if err != nil {
			return nil, wrap(err)
		}
		return s, nil
	case "integer":
		s, err := plistText(d)
		if err != nil {
			return nil, wrap(err)
		}
		n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return nil, wrap(err)
		}
		return n, nil
	case "true", "false":
		if err := d.Skip(); err != nil {
			return nil, wrap(err)
		}
		return se.Name.Local == "true", nil
	case "data":
		s, err := plistText(d)
		if err != nil {
			return nil, wrap(err)
		}
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
		if err != nil {
			return nil, wrap(err)
		}
		return b, nil
	}
	return nil, fmt.Errorf("%w: unknown element %q", ErrPlist, se.Name.Local)
}

// Image is an attached disk image from hdiutil info -plist.
type Image struct {
	Path      string   // image-path
	Disk      string   // whole-disk device of the image (/dev/diskN), for detach
	Mounts    []string // partition mount-point values
	MountDevs []string // dev-entry of the partition at Mounts[i] (/dev/diskNsM)
	Encrypted bool     // image-encrypted; a missing key counts as false
}

var wholeDisk = regexp.MustCompile(`^/dev/disk[0-9]+$`)

// ParseInfo returns the images from hdiutil info -plist output. An image without
// a whole-disk device is an error: there is nothing to detach it by.
func ParseInfo(v any) ([]Image, error) {
	root, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: root is not a dict", ErrPlist)
	}
	raw, ok := root["images"]
	if !ok {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: images is not an array", ErrPlist)
	}
	var out []Image
	for i, it := range list {
		d, ok := it.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: images[%d] is not a dict", ErrPlist, i)
		}
		img := Image{}
		img.Path, _ = d["image-path"].(string)
		img.Encrypted, _ = d["image-encrypted"].(bool)
		ents, _ := d["system-entities"].([]any)
		for _, e := range ents {
			em, ok := e.(map[string]any)
			if !ok {
				continue
			}
			dev, _ := em["dev-entry"].(string)
			if img.Disk == "" && wholeDisk.MatchString(dev) {
				img.Disk = dev
			}
			if mp, ok := em["mount-point"].(string); ok && mp != "" {
				img.Mounts = append(img.Mounts, mp)
				img.MountDevs = append(img.MountDevs, dev)
			}
		}
		if img.Path == "" || img.Disk == "" {
			return nil, fmt.Errorf("%w: images[%d] without image-path or dev-entry", ErrPlist, i)
		}
		out = append(out, img)
	}
	return out, nil
}

// MatchImages returns the images of this vault: the image path equals bundle or
// a partition is mounted at mount. canon normalizes paths (resolving
// links /var -> /private/var).
func MatchImages(imgs []Image, bundle, mount string, canon func(string) string) []Image {
	b, m := canon(bundle), canon(mount)
	var out []Image
	for _, img := range imgs {
		hit := canon(img.Path) == b
		for _, mp := range img.Mounts {
			if canon(mp) == m {
				hit = true
			}
		}
		if hit {
			out = append(out, img)
		}
	}
	return out
}

// CheckOwn checks that an image mounted at the mount point is the vault image:
// its path is bundle and it is encrypted. The .keyer-id label alone does not
// prove this: it is hex(vault_id), public in keyer.json, so any image mounted
// at the mount point could carry it, and the clients of the place would write
// to that image in plaintext.
func (img Image) CheckOwn(bundle string, canon func(string) string) error {
	if canon(img.Path) != canon(bundle) {
		return fmt.Errorf("foreign disk image %s mounted at the mount point instead of %s", img.Path, bundle)
	}
	if !img.Encrypted {
		return fmt.Errorf("disk image %s is not encrypted", img.Path)
	}
	return nil
}

// DevAt returns the device of the partition mounted at mount, or "".
func (img Image) DevAt(mount string, canon func(string) string) string {
	m := canon(mount)
	for i, mp := range img.Mounts {
		if canon(mp) == m && i < len(img.MountDevs) {
			return img.MountDevs[i]
		}
	}
	return ""
}

// MountedAt reports whether a partition of the image is mounted at mount.
func (img Image) MountedAt(mount string, canon func(string) string) bool {
	m := canon(mount)
	for _, mp := range img.Mounts {
		if canon(mp) == m {
			return true
		}
	}
	return false
}

// SparseSize is the image growth limit; a sparsebundle uses disk space only for
// written data.
const SparseSize = "64g"

// CreateArgs returns hdiutil create args: an encrypted APFS sparsebundle, password
// from stdin, volume root owned by uid:gid with mode 0700.
func CreateArgs(bundle, volname string, uid, gid int) []string {
	return []string{
		"create", "-quiet",
		"-type", "SPARSEBUNDLE", "-fs", "APFS", "-size", SparseSize,
		"-encryption", "AES-256", "-stdinpass",
		"-volname", volname,
		"-uid", strconv.Itoa(uid), "-gid", strconv.Itoa(gid), "-mode", "0700",
		bundle,
	}
}

// AttachArgs returns hdiutil attach args at mount, hidden from Finder, without
// auto-open, with owners on; password from stdin; result as plist.
func AttachArgs(bundle, mount string) []string {
	return []string{
		"attach", "-plist", "-stdinpass",
		"-nobrowse", "-noautoopen", "-noverify", "-owners", "on",
		"-mountpoint", mount,
		bundle,
	}
}

// DetachArgs returns hdiutil detach args for the image device or mount point;
// force means forced detach.
func DetachArgs(target string, force bool) []string {
	args := []string{"detach", "-quiet"}
	if force {
		args = append(args, "-force")
	}
	return append(args, target)
}

// InfoArgs returns hdiutil info args with plist output.
func InfoArgs() []string { return []string{"info", "-plist"} }

// VolumeName is the volume name for a place; visible in the mount list.
func VolumeName(place string) string { return "keyer-" + place }

// StdinPass builds the -stdinpass input: the password and a terminating NUL. A
// password with an embedded NUL is rejected: hdiutil reads up to the first NUL.
// Returns the input length; dst must hold len(pw)+1.
func StdinPass(dst, pw []byte) (int, error) {
	if len(pw) == 0 {
		return 0, errors.New("empty password")
	}
	for _, c := range pw {
		if c == 0 {
			return 0, errors.New("password contains a NUL byte")
		}
	}
	if len(dst) < len(pw)+1 {
		return 0, errors.New("password buffer too small")
	}
	copy(dst, pw)
	dst[len(pw)] = 0
	return len(pw) + 1, nil
}
