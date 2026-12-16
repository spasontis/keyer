package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestExampleSettings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("example uses Linux paths")
	}
	s, err := LoadSettings(filepath.Join("..", "..", "docs", "settings.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := s.Client("chrome")
	if !ok || len(c.MatchPaths()) != 2 {
		t.Fatalf("client chrome: %+v", c)
	}
	tg, _ := s.Client("telegram")
	if got := tg.MatchPaths(); len(got) != 1 || got[0] != "/opt/example/Telegram/Telegram" {
		t.Fatalf("default match: %v", got)
	}
}

func TestSettingsRejects(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux paths")
	}
	base := `{"format":1,"clients":[{"name":"c","exec":["/bin/c"],"links":[{"path":"/home/x/p","target":"c/p"}]}],"ssh":{}}`
	if _, err := ParseSettings([]byte(base)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"format":             strings.Replace(base, `"format":1`, `"format":2`, 1),
		"unknown field":      strings.Replace(base, `"ssh":{}`, `"ssh":{},"x":1`, 1),
		"relative exec":      strings.Replace(base, `"/bin/c"`, `"bin/c"`, 1),
		"unclean exec":       strings.Replace(base, `"/bin/c"`, `"/bin/../c"`, 1),
		"target with ..":     strings.Replace(base, `"c/p"`, `"../p"`, 1),
		"absolute target":    strings.Replace(base, `"c/p"`, `"/etc/p"`, 1),
		"target in .keyer":   strings.Replace(base, `"c/p"`, `".keyer/settings.json"`, 1),
		"target is label":    strings.Replace(base, `"c/p"`, `".keyer-id"`, 1),
		"empty name":         strings.Replace(base, `"name":"c"`, `"name":""`, 1),
		"name with /":        strings.Replace(base, `"name":"c"`, `"name":"a/b"`, 1),
		"control_dir":        strings.Replace(base, `"ssh":{}`, `"ssh":{"control_dir":"cm"}`, 1),
		"service no actions": strings.Replace(base, `"ssh":{}`, `"ssh":{},"services":[{"name":"s"}]`, 1),
		"duplicate name":     strings.Replace(base, `"ssh":{}`, `"ssh":{},"services":[{"name":"c","match":["/bin/s"]}]`, 1),
		"trailing data":      base + `{}`,
	}
	for name, data := range bad {
		if _, err := ParseSettings([]byte(data)); !errors.Is(err, ErrSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidPlace(t *testing.T) {
	for _, ok := range []string{"sessions", "café", "work-1", "a_b", "x.y"} {
		if err := ValidPlace(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "all", "ALL", "..", ".hidden", "a/b", `a\b`, "-x", strings.Repeat("é", 65)} {
		if err := ValidPlace(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if !IsAll("all") || IsAll("sessions") {
		t.Fatal("IsAll")
	}
}

func TestKeyList(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cfg", "keys.json")
	k, err := LoadKeyList(p)
	if err != nil || len(k.Keys) != 0 {
		t.Fatalf("missing file: %v", err)
	}
	ids, _ := k.IDs()
	if len(ids) != 5 || ids[3] != (USBID{0x1050, 0x0406}) || ids[4] != (USBID{0x1050, 0x0407}) {
		t.Fatalf("default USB IDs: %v", ids)
	}
	k.Keys = append(k.Keys, Key{Label: "key-1", RPID: "keyer:", CredID: []byte{1, 2}})
	k.USBIDs = []string{"1050:0407"}
	if err := SaveKeyList(p, k); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	k2, err := LoadKeyList(p)
	if err != nil {
		t.Fatal(err)
	}
	if kk, ok := k2.Key("key-1"); !ok || string(kk.CredID) != "\x01\x02" {
		t.Fatal("key not read")
	}
	ids, _ = k2.IDs()
	if len(ids) != 1 || ids[0].PID != 0x0407 {
		t.Fatalf("USB ID: %v", ids)
	}
	for _, bad := range []string{"1050-0406", "105:0406", "zzzz:0406"} {
		if _, err := ParseUSBID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	k2.Keys = append(k2.Keys, k2.Keys[0])
	if err := k2.Validate(); err == nil {
		t.Fatal("duplicate label accepted")
	}
}

// A resident key entry carries the user ID and no credential ID; mixing
// the two forms is refused.
func TestKeyListResident(t *testing.T) {
	uid := []byte("0123456789abcdef")
	ok := KeyList{Format: SettingsFormat, Keys: []Key{
		{Label: "key-1", RPID: "keyer:", CredID: []byte{1}},
		{Label: "key-2", RPID: "keyer:", Resident: true, UserID: uid},
	}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if k, found := ok.ByUserID(uid); !found || k.Label != "key-2" {
		t.Fatal("resident key not found by user ID")
	}
	if _, found := ok.ByUserID([]byte{1}); found {
		t.Fatal("non-resident key found by user ID")
	}
	for name, k := range map[string]Key{
		"resident with cred_id":  {Label: "x", RPID: "keyer:", Resident: true, UserID: uid, CredID: []byte{1}},
		"resident without uid":   {Label: "x", RPID: "keyer:", Resident: true},
		"resident uid too long":  {Label: "x", RPID: "keyer:", Resident: true, UserID: make([]byte, 65)},
		"non-resident with uid":  {Label: "x", RPID: "keyer:", CredID: []byte{1}, UserID: uid},
		"non-resident no cred":   {Label: "x", RPID: "keyer:"},
		"resident without rp_id": {Label: "x", Resident: true, UserID: uid},
	} {
		l := KeyList{Format: SettingsFormat, Keys: []Key{k}}
		if err := l.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestKeysExample(t *testing.T) {
	k, err := LoadKeyList(filepath.Join("..", "..", "docs", "keys.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	ids, err := k.IDs()
	if err != nil || len(ids) != 3 || ids[2] != (USBID{0x20a0, 0x42b1}) {
		t.Fatalf("devices %v: %v", ids, err)
	}
	if _, ok := k.Key("key-1"); !ok {
		t.Fatal("key-1 not read")
	}
}

func TestDeviceListDefault(t *testing.T) {
	for name, k := range map[string]KeyList{
		"no field":    {Format: SettingsFormat},
		"empty lists": {Format: SettingsFormat, Devices: []Device{}, USBIDs: []string{}},
	} {
		ids, err := k.IDs()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(ids) != len(DefaultUSBIDs) {
			t.Fatalf("%s: %v, want the default list", name, ids)
		}
		for i := range ids {
			if ids[i] != DefaultUSBIDs[i] {
				t.Fatalf("%s: %v, want the default list", name, ids)
			}
		}
	}
	ids, _ := (&KeyList{Format: SettingsFormat}).IDs()
	ids[0] = USBID{0x20a0, 0x42b1}
	if DefaultUSBIDs[0] == ids[0] {
		t.Fatal("IDs returned the default list itself, not a copy")
	}
	for _, id := range DefaultUSBIDs {
		if id.VID != YubicoVID {
			t.Fatalf("default list: %v", id)
		}
	}
}

func TestDeviceListCustom(t *testing.T) {
	data := []byte(`{"format": 1,
  "devices": [
    {"vendor": "20a0", "product": "42b1", "name": "Nitrokey 3"},
    {"vendor": "1050", "product": "0407"},
    {"vendor": "20A0", "product": "42B1"}
  ],
  "usb_ids": ["1050:0407", "096e:0858"],
  "keys": []}`)
	k, err := ParseKeyList(data)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := k.IDs()
	if err != nil {
		t.Fatal(err)
	}
	want := []USBID{{0x20a0, 0x42b1}, {0x1050, 0x0407}, {0x096e, 0x0858}}
	if len(ids) != len(want) {
		t.Fatalf("%v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("%v, want %v", ids, want)
		}
	}
	// A custom list replaces the default one: other Yubico PIDs are not listed.
	for _, id := range ids {
		if id == (USBID{YubicoVID, 0x0406}) {
			t.Fatal("default list merged into a custom list")
		}
	}

	p := filepath.Join(t.TempDir(), "keys.json")
	if err := SaveKeyList(p, k); err != nil {
		t.Fatal(err)
	}
	k2, err := LoadKeyList(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(k2.Devices) != 3 || k2.Devices[0].Name != "Nitrokey 3" {
		t.Fatalf("devices after save: %+v", k2.Devices)
	}

	bad := map[string]Device{
		"short vendor":    {Vendor: "20a", Product: "42b1"},
		"long product":    {Vendor: "20a0", Product: "042b1"},
		"not hexadecimal": {Vendor: "zz00", Product: "42b1"},
		"sign":            {Vendor: "+20a", Product: "42b1"},
		"empty":           {},
		"vendor 0000":     {Vendor: "0000", Product: "0001"},
		"control in name": {Vendor: "20a0", Product: "42b1", Name: "a\nb"},
		"name too long":   {Vendor: "20a0", Product: "42b1", Name: strings.Repeat("n", 65)},
	}
	for name, d := range bad {
		kl := KeyList{Format: SettingsFormat, Devices: []Device{d}}
		if _, err := kl.IDs(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if err := kl.Validate(); !errors.Is(err, ErrSettings) {
			t.Errorf("%s: validation %v", name, err)
		}
	}
	if _, err := ParseKeyList([]byte(`{"format": 1, "devices": [{"vendor": "20a0", "product": "42b1", "serial": "1"}], "keys": []}`)); err == nil {
		t.Error("unknown device field accepted")
	}
}

func TestLayout(t *testing.T) {
	d := t.TempDir()
	l := Layout{Data: filepath.Join(d, "data"), State: filepath.Join(d, "state"), Config: filepath.Join(d, "cfg"), Run: filepath.Join(d, "run")}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := l.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"b", "a", "empty"} {
		os.MkdirAll(filepath.Join(l.Data, n), 0o700)
	}
	os.WriteFile(filepath.Join(l.Data, "a", "keyer.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(l.Data, "b", "keyer.json"), []byte("{}"), 0o600)
	ps, err := l.Places()
	if err != nil || strings.Join(ps, ",") != "a,b" {
		t.Fatalf("places %v %v", ps, err)
	}
	if _, err := l.PlaceRoot("../x"); err == nil {
		t.Fatal("directory escape accepted")
	}
	if err := (Layout{Data: "rel"}).Validate(); err == nil {
		t.Fatal("relative directory accepted")
	}
}

func TestSettingsLevelAndTimers(t *testing.T) {
	base := `{"format":1,"clients":[],"ssh":{}`
	s, err := ParseSettings([]byte(base + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Level != 0 || s.MaxOpenDuration() != 0 || s.IdleCloseDuration() != 0 {
		t.Fatalf("defaults: %+v", s)
	}
	s, err = ParseSettings([]byte(base + `,"level":9,"max_open":120,"idle_close":15}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Level != 9 || s.MaxOpenDuration() != 2*time.Hour || s.IdleCloseDuration() != 15*time.Minute {
		t.Fatalf("parsed: %+v", s)
	}
	if _, err := ParseSettings([]byte(base + `,"max_open":10080,"idle_close":10080}`)); err != nil {
		t.Fatalf("upper bound: %v", err)
	}
	bad := map[string]string{
		"level negative":      `,"level":-1}`,
		"level too high":      `,"level":10}`,
		"level fraction":      `,"level":1.5}`,
		"level string":        `,"level":"1"}`,
		"max_open negative":   `,"max_open":-5}`,
		"max_open too long":   `,"max_open":10081}`,
		"idle_close negative": `,"idle_close":-1}`,
		"idle_close too long": `,"idle_close":10081}`,
		"idle_close fraction": `,"idle_close":0.5}`,
	}
	for name, tail := range bad {
		if _, err := ParseSettings([]byte(base + tail)); !errors.Is(err, ErrSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseMachine(t *testing.T) {
	if m, err := ParseMachine([]byte(`{"format":1,"ssh":{"control_dir":"/x/cm"}}`)); err != nil || m.SSH.ControlDir != "/x/cm" {
		t.Fatalf("valid: %v %v", m, err)
	}
	for _, bad := range []string{
		`{"format":2}`,
		`{"format":1,"ssh":{"control_dir":"cm"}}`,
		`{"format":1,"ssh":{"control_dir":"/x/../cm"}}`,
		`{"format":1,"other":1}`,
		`{"format":1,"gpg_with_open":{"work":0}}`,
		`{"format":1,"gpg_with_open":{"work":10000}}`,
		`{"format":1,"gpg_with_open":{"all":1}}`,
		`{"format":1,"gpg_with_open":{"a/b":1}}`,
	} {
		if _, err := ParseMachine([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	if m, err := ParseMachine([]byte(`{"format":1,"gpg_with_open":{"work":1}}`)); err != nil || m.GPGWithOpen["work"] != 1 {
		t.Fatalf("gpg_with_open: %v %v", m, err)
	}
	m, err := LoadMachine(t.TempDir() + "/machine.json")
	if err != nil || m.SSH.ControlDir != "" {
		t.Fatalf("missing file: %v %v", m, err)
	}
}
