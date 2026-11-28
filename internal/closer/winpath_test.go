package closer

import "testing"

func TestSamePath(t *testing.T) {
	yes := [][2]string{
		{`C:\Program Files\App\app.exe`, `c:\program files\app\APP.EXE`},
		{`\\?\C:\Program Files\App\app.exe`, `C:\Program Files\App\app.exe`},
		{`C:/Program Files/App/app.exe`, `C:\Program Files\App\app.exe`},
		{`C:\dir\`, `C:\dir`},
		{`\\?\UNC\server\share\a.exe`, `\\server\share\a.exe`},
	}
	for _, c := range yes {
		if !SamePath(c[0], c[1]) {
			t.Errorf("%q and %q do not match", c[0], c[1])
		}
	}
	no := [][2]string{
		{`C:\App\app.exe`, `C:\App\app2.exe`},
		{`C:\App\app.exe`, `D:\App\app.exe`},
		{``, ``},
		{`C:\App\app.exe`, ``},
	}
	for _, c := range no {
		if SamePath(c[0], c[1]) {
			t.Errorf("%q and %q match", c[0], c[1])
		}
	}
	if NormPath(`C:\`) != `C:\` {
		t.Fatalf("drive root: %q", NormPath(`C:\`))
	}
}

func TestInsideDir(t *testing.T) {
	mnt := `C:\Users\example\AppData\Local\keyer\work\mnt`
	if !InsideDir(`c:\users\example\appdata\local\keyer\work\mnt\telegram\tdata\key`, mnt) {
		t.Fatal("file inside the mount point not found")
	}
	if InsideDir(mnt, mnt) {
		t.Fatal("the mount point itself counted as inside")
	}
	if InsideDir(`C:\Users\example\AppData\Local\keyer\work\mnt2\x`, mnt) {
		t.Fatal("sibling directory with a common prefix counted as inside")
	}
	if !InsideDir(`D:\x`, `D:\`) {
		t.Fatal("file at the drive root not found")
	}
	if InsideDir(`C:\x`, ``) {
		t.Fatal("empty directory")
	}
}

func TestMatchExe(t *testing.T) {
	list := []string{`C:\Apps\Telegram\Telegram.exe`, `C:\Apps\Chrome\chrome.exe`}
	if !MatchExe(`\\?\c:\apps\telegram\telegram.exe`, list) {
		t.Fatal("match not found")
	}
	if MatchExe(`C:\Other\Telegram.exe`, list) {
		t.Fatal("match by name without path")
	}
}
