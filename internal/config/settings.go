// Package config holds the settings inside a vault (clients, links,
// services, SSH), the key list outside the vault and the per-OS path layout.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// SettingsFormat is the format version of settings.json and keys.json.
const SettingsFormat = 1

const maxConfig = 256 << 10

// ErrSettings reports settings that failed validation.
var ErrSettings = errors.New("settings rejected")

// Settings is mnt/.keyer/settings.json inside the vault. Paths are
// machine-specific, so the repository has only an example with fictitious paths.
type Settings struct {
	Format   int       `json:"format"`
	Clients  []Client  `json:"clients"`
	Services []Service `json:"services,omitempty"`
	SSH      SSH       `json:"ssh"`
	// LockFirst locks the screen as the first close step instead of the last.
	LockFirst bool `json:"lock_first,omitempty"`
	// Level is the sensitivity level of the place, 0 to MaxLevel; higher is
	// more sensitive. A close of several places closes higher levels first;
	// keyer close <place> also closes open places with a higher level.
	Level int `json:"level,omitempty"`
	// MaxOpen is the longest time the place stays open, in minutes; 0 is off.
	MaxOpen int `json:"max_open,omitempty"`
	// IdleClose closes the place after this much user input idle time, in
	// minutes; 0 is off.
	IdleClose int `json:"idle_close,omitempty"`
}

// MaxLevel is the highest sensitivity level.
const MaxLevel = 9

// MaxTimerMinutes bounds max_open and idle_close: 7 days.
const MaxTimerMinutes = 7 * 24 * 60

// MaxOpenDuration returns max_open as a duration; 0 is off.
func (s *Settings) MaxOpenDuration() time.Duration {
	return time.Duration(s.MaxOpen) * time.Minute
}

// IdleCloseDuration returns idle_close as a duration; 0 is off.
func (s *Settings) IdleCloseDuration() time.Duration {
	return time.Duration(s.IdleClose) * time.Minute
}

// Client is a program whose profile is stored in the vault.
type Client struct {
	Name string `json:"name"`
	// Exec is the start command for keyer run; Exec[0] is an absolute path.
	Exec []string `json:"exec"`
	// Match lists absolute paths of the programs to close; empty means Exec[0].
	Match []string `json:"match,omitempty"`
	Links []Link   `json:"links,omitempty"`
}

// Link is a client path that links into the vault mount point.
type Link struct {
	Path   string `json:"path"`   // absolute link path
	Target string `json:"target"` // path inside the mount point, relative
}

// Service is a service that holds vault files open, such as a local server
// that keeps its files in the vault.
type Service struct {
	Name string `json:"name"`
	// Stop is the stop command as an argument array, without a shell.
	Stop  []string `json:"stop,omitempty"`
	Match []string `json:"match,omitempty"`
}

// SSH holds the ControlPath directory; empty skips the socket step.
type SSH struct {
	ControlDir string `json:"control_dir,omitempty"`
}

// MatchPaths returns the client program paths to close.
func (c Client) MatchPaths() []string {
	if len(c.Match) > 0 {
		return c.Match
	}
	if len(c.Exec) > 0 {
		return c.Exec[:1]
	}
	return nil
}

// Client finds a client by name.
func (s *Settings) Client(name string) (*Client, bool) {
	for i := range s.Clients {
		if s.Clients[i].Name == name {
			return &s.Clients[i], true
		}
	}
	return nil, false
}

func decodeStrict(data []byte, v any) error {
	if len(data) > maxConfig {
		return fmt.Errorf("exceeds %d bytes", maxConfig)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the object")
	}
	return nil
}

// ParseSettings parses and validates settings.
func ParseSettings(data []byte) (*Settings, error) {
	var s Settings
	if err := decodeStrict(data, &s); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSettings, err)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// LoadSettings reads the settings of an open vault.
func LoadSettings(path string) (*Settings, error) {
	data, err := readLimited(path)
	if err != nil {
		return nil, err
	}
	return ParseSettings(data)
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxConfig+1))
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrSettings, fmt.Sprintf(format, a...))
}

// ValidName validates a client, service or place name: letters, digits,
// "-", "_", "." not as the first character; up to 64 characters.
func ValidName(n string) error {
	if n == "" || len([]rune(n)) > 64 || n[0] == '.' || n[0] == '-' {
		return errors.New("name: 1 to 64 characters, not starting with a dot or hyphen")
	}
	for _, r := range n {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.') {
			return fmt.Errorf("name %q: invalid character", n)
		}
	}
	return nil
}

func absPath(p string) error {
	if p == "" || strings.ContainsRune(p, 0) || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("path %q is not absolute or not clean", p)
	}
	return nil
}

// relTarget validates a path inside the mount point: relative, no "..",
// not in the .keyer service directory and not the vault label.
func relTarget(p string) error {
	if p == "" || strings.ContainsRune(p, 0) || filepath.IsAbs(p) || filepath.VolumeName(p) != "" {
		return fmt.Errorf("target %q must be relative", p)
	}
	c := filepath.Clean(p)
	if c != p || c == "." || c == ".." || strings.HasPrefix(c, ".."+string(filepath.Separator)) {
		return fmt.Errorf("target %q escapes the mount point", p)
	}
	first := strings.SplitN(filepath.ToSlash(c), "/", 2)[0]
	if first == ".keyer" || first == ".keyer-id" {
		return fmt.Errorf("target %q is in the service directory", p)
	}
	return nil
}

func argv(a []string) error {
	if len(a) == 0 {
		return errors.New("empty command")
	}
	if err := absPath(a[0]); err != nil {
		return err
	}
	for _, s := range a {
		if strings.ContainsRune(s, 0) {
			return errors.New("NUL character in argument")
		}
	}
	return nil
}

// Validate checks the whole settings.
func (s *Settings) Validate() error {
	if s.Format != SettingsFormat {
		return bad("format %d, expected %d", s.Format, SettingsFormat)
	}
	names := map[string]bool{}
	links := map[string]bool{}
	for i, c := range s.Clients {
		if err := ValidName(c.Name); err != nil {
			return bad("client %d: %v", i, err)
		}
		if names[c.Name] {
			return bad("client %q is duplicated", c.Name)
		}
		names[c.Name] = true
		if err := argv(c.Exec); err != nil {
			return bad("client %q, exec: %v", c.Name, err)
		}
		for _, m := range c.Match {
			if err := absPath(m); err != nil {
				return bad("client %q, match: %v", c.Name, err)
			}
		}
		for _, l := range c.Links {
			if err := absPath(l.Path); err != nil {
				return bad("client %q, link: %v", c.Name, err)
			}
			if err := relTarget(l.Target); err != nil {
				return bad("client %q, link: %v", c.Name, err)
			}
			if links[l.Path] {
				return bad("link %q is duplicated", l.Path)
			}
			links[l.Path] = true
		}
	}
	for i, sv := range s.Services {
		if err := ValidName(sv.Name); err != nil {
			return bad("service %d: %v", i, err)
		}
		if names[sv.Name] {
			return bad("name %q is duplicated", sv.Name)
		}
		names[sv.Name] = true
		if len(sv.Stop) == 0 && len(sv.Match) == 0 {
			return bad("service %q: neither stop nor match", sv.Name)
		}
		if len(sv.Stop) > 0 {
			if err := argv(sv.Stop); err != nil {
				return bad("service %q, stop: %v", sv.Name, err)
			}
		}
		for _, m := range sv.Match {
			if err := absPath(m); err != nil {
				return bad("service %q, match: %v", sv.Name, err)
			}
		}
	}
	if s.SSH.ControlDir != "" {
		if err := absPath(s.SSH.ControlDir); err != nil {
			return bad("ssh.control_dir: %v", err)
		}
	}
	if s.Level < 0 || s.Level > MaxLevel {
		return bad("level %d: expected 0 to %d", s.Level, MaxLevel)
	}
	if s.MaxOpen < 0 || s.MaxOpen > MaxTimerMinutes {
		return bad("max_open %d: expected 0 to %d minutes", s.MaxOpen, MaxTimerMinutes)
	}
	if s.IdleClose < 0 || s.IdleClose > MaxTimerMinutes {
		return bad("idle_close %d: expected 0 to %d minutes", s.IdleClose, MaxTimerMinutes)
	}
	return nil
}

// USBID is a USB vendor and product ID.
type USBID struct {
	VID, PID uint16
}

func (u USBID) String() string { return fmt.Sprintf("%04x:%04x", u.VID, u.PID) }

// YubicoVID is the Yubico USB vendor ID, used by the built-in device list.
const YubicoVID uint16 = 0x1050

// DefaultUSBIDs is the built-in device list, used when keys.json lists no
// devices: the Yubico USB IDs with a FIDO interface (Yubico table "YubiKey
// USB ID Values"): 0x0120 Security Key, 0x0402 YubiKey 4/5 FIDO, 0x0403
// OTP+FIDO, 0x0406 FIDO+CCID, 0x0407 OTP+FIDO+CCID (YubiKey 5 factory
// default). The PID changes with the set of enabled interfaces.
var DefaultUSBIDs = []USBID{
	{YubicoVID, 0x0120}, {YubicoVID, 0x0402}, {YubicoVID, 0x0403},
	{YubicoVID, 0x0406}, {YubicoVID, 0x0407},
}

// ParseUSBID parses "vvvv:pppp" in hexadecimal.
func ParseUSBID(s string) (USBID, error) {
	v, p, ok := strings.Cut(s, ":")
	if !ok || len(v) != 4 || len(p) != 4 {
		return USBID{}, fmt.Errorf("USB ID %q: expected vvvv:pppp", s)
	}
	return parseVIDPID(v, p)
}

func parseVIDPID(v, p string) (USBID, error) {
	vv, err1 := strconv.ParseUint(v, 16, 16)
	pp, err2 := strconv.ParseUint(p, 16, 16)
	if len(v) != 4 || len(p) != 4 || err1 != nil || err2 != nil {
		return USBID{}, fmt.Errorf("USB ID: vendor %q, product %q: expected 4 hexadecimal digits each", v, p)
	}
	if vv == 0 {
		return USBID{}, fmt.Errorf("USB ID %s:%s: vendor 0000 is not valid", v, p)
	}
	return USBID{uint16(vv), uint16(pp)}, nil
}

// Device is one hardware key model in the device list: a USB vendor and
// product ID in hexadecimal and an optional display name.
type Device struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Name    string `json:"name,omitempty"`
}

// KeyList is keys.json outside the vault: key credentials and the device
// list for the watcher and the key backends. Not a secret: a credential ID
// is useless without the key itself.
type KeyList struct {
	Format int `json:"format"`
	// Devices is the device list; empty means DefaultUSBIDs.
	Devices []Device `json:"devices,omitempty"`
	// USBIDs is the earlier "vvvv:pppp" form of the device list, still read
	// and merged with Devices.
	USBIDs []string `json:"usb_ids,omitempty"`
	Keys   []Key    `json:"keys"`
}

// Key is a credential on one FIDO2 key. A non-resident credential is named
// by its credential ID, which this file carries to other machines. A
// resident credential lives on the key and is found there without this
// file; its entry only maps the user ID to a label for messages.
type Key struct {
	Label    string `json:"label"`
	RPID     string `json:"rp_id"`
	CredID   []byte `json:"cred_id,omitempty"`
	Resident bool   `json:"resident,omitempty"`
	UserID   []byte `json:"user_id,omitempty"`
}

// IDs returns the device list without duplicates. Empty devices and usb_ids
// mean DefaultUSBIDs, never "any device".
func (k *KeyList) IDs() ([]USBID, error) {
	var out []USBID
	seen := map[USBID]bool{}
	add := func(id USBID) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for i, d := range k.Devices {
		id, err := parseVIDPID(d.Vendor, d.Product)
		if err != nil {
			return nil, fmt.Errorf("device %d: %v", i, err)
		}
		if len([]rune(d.Name)) > 64 || strings.IndexFunc(d.Name, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("device %d: name: up to 64 characters, no control characters", i)
		}
		add(id)
	}
	for _, s := range k.USBIDs {
		id, err := ParseUSBID(s)
		if err != nil {
			return nil, err
		}
		add(id)
	}
	if len(out) == 0 {
		return append([]USBID(nil), DefaultUSBIDs...), nil
	}
	return out, nil
}

// Key finds a key by label.
func (k *KeyList) Key(label string) (*Key, bool) {
	for i := range k.Keys {
		if k.Keys[i].Label == label {
			return &k.Keys[i], true
		}
	}
	return nil, false
}

// ByUserID finds a resident key by user ID.
func (k *KeyList) ByUserID(uid []byte) (*Key, bool) {
	for i := range k.Keys {
		if k.Keys[i].Resident && bytes.Equal(k.Keys[i].UserID, uid) {
			return &k.Keys[i], true
		}
	}
	return nil, false
}

// Validate checks the key list.
func (k *KeyList) Validate() error {
	if k.Format != SettingsFormat {
		return bad("keys.json: format %d, expected %d", k.Format, SettingsFormat)
	}
	if _, err := k.IDs(); err != nil {
		return bad("keys.json: %v", err)
	}
	seen := map[string]bool{}
	for i, key := range k.Keys {
		if key.Label == "" || len([]rune(key.Label)) > 64 || strings.ContainsAny(key.Label, "\n\x00/\\") {
			return bad("keys.json: key %d: label", i)
		}
		if seen[key.Label] {
			return bad("keys.json: label %q is duplicated", key.Label)
		}
		seen[key.Label] = true
		if key.RPID == "" {
			return bad("keys.json: key %q: rp_id", key.Label)
		}
		if key.Resident {
			if len(key.CredID) != 0 || len(key.UserID) == 0 || len(key.UserID) > 64 {
				return bad("keys.json: key %q: a resident key has user_id of 1 to 64 bytes and no cred_id", key.Label)
			}
			continue
		}
		if len(key.CredID) == 0 || len(key.CredID) > 1024 || len(key.UserID) != 0 {
			return bad("keys.json: key %q: rp_id or cred_id", key.Label)
		}
	}
	return nil
}

// ParseKeyList parses keys.json.
func ParseKeyList(data []byte) (*KeyList, error) {
	var k KeyList
	if err := decodeStrict(data, &k); err != nil {
		return nil, fmt.Errorf("%w: keys.json: %v", ErrSettings, err)
	}
	if err := k.Validate(); err != nil {
		return nil, err
	}
	return &k, nil
}

// LoadKeyList reads keys.json; a missing file yields an empty list.
func LoadKeyList(path string) (*KeyList, error) {
	data, err := readLimited(path)
	if errors.Is(err, os.ErrNotExist) {
		return &KeyList{Format: SettingsFormat}, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseKeyList(data)
}

// SaveKeyList writes keys.json atomically with mode 0600.
func SaveKeyList(path string, k *KeyList) error {
	if err := k.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".keys.json.*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// CredTag returns the first 8 hex characters of the credential ID SHA-256 for the journal.
func CredTag(credID []byte) string {
	return credTag(credID)
}

// Machine is machine.json outside the vault: settings of this machine that
// must work with no place open. Not a secret and not carried to other
// machines: paths differ per machine.
type Machine struct {
	Format int `json:"format"`
	// SSH.ControlDir is closed by every close of everything (key removed,
	// poll failing, keyer close all, watcher start), with or without open
	// places: master connections opened by a touch must not outlive the key.
	SSH SSH `json:"ssh,omitempty"`
	// GPGWithOpen maps a place to the generation of the OpenPGP key that
	// its open loads into the agent of the place with the same touch: the
	// salt of that generation goes to the key next to the slot salt, so it
	// is read before the touch, outside the vault. Only an open by a
	// resident slot uses it.
	GPGWithOpen map[string]int `json:"gpg_with_open,omitempty"`
}

// MaxGPGGeneration mirrors openpgpkey.MaxGeneration.
const MaxGPGGeneration = 9999

// Validate checks the format, that the ControlPath directory is absolute,
// and the places and generations of gpg_with_open.
func (m *Machine) Validate() error {
	if m.Format != SettingsFormat {
		return bad("machine.json: format %d, expected %d", m.Format, SettingsFormat)
	}
	for p, g := range m.GPGWithOpen {
		if err := ValidPlace(p); err != nil {
			return bad("machine.json: gpg_with_open: %v", err)
		}
		if g < 1 || g > MaxGPGGeneration {
			return bad("machine.json: gpg_with_open: %s: generation %d, expected 1-%d", p, g, MaxGPGGeneration)
		}
	}
	if m.SSH.ControlDir != "" {
		if err := absPath(m.SSH.ControlDir); err != nil {
			return bad("machine.json: ssh.control_dir: %v", err)
		}
	}
	return nil
}

// ParseMachine parses machine.json.
func ParseMachine(data []byte) (*Machine, error) {
	var m Machine
	if err := decodeStrict(data, &m); err != nil {
		return nil, fmt.Errorf("%w: machine.json: %v", ErrSettings, err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// LoadMachine reads machine.json; a missing file yields empty settings.
func LoadMachine(path string) (*Machine, error) {
	data, err := readLimited(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Machine{Format: SettingsFormat}, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseMachine(data)
}
