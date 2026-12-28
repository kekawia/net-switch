package wintrust

import (
	"errors"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

const (
	windowsOwnEntry = "S-1-15-3-65536-1888954469-739942743-1668119174-2468466756-4239452838-1296943325-355587736-700089176"

	// Read from real PCs on 2026-12-24 and 28: C:\ and a freshly formatted second
	// drive on Windows 11, the second drive on Windows Server 2025, and the two
	// folders of Windows' own that Net Switch is in.
	normalC      = "O:" + TrustedInstaller + "G:SYD:PAI(A;;LC;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;;0x1000a1;;;" + windowsOwnEntry + ")"
	secondDrive  = "O:SYG:SYD:(A;OICIIO;SDGXGWGR;;;AU)(A;;0x1301bf;;;AU)(A;;FA;;;SY)(A;OICIIO;GA;;;SY)(A;OICIIO;GA;;;BA)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)"
	serverDrive  = "O:SYG:SYD:(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;BU)(A;CI;LC;;;BU)(A;CIIO;DC;;;BU)(A;;0x1200a9;;;WD)"
	programFiles = "O:" + TrustedInstaller + "G:SYD:PAI(A;OICIIO;GA;;;CO)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;BA)(A;;0x1301bf;;;BA)(A;OICIIO;GXGR;;;BU)(A;;0x1200a9;;;BU)(A;CIIO;GA;;;" + TrustedInstaller + ")(A;;FA;;;" + TrustedInstaller + ")(A;;0x1200a9;;;AC)"
	programData  = "O:SYG:SY" + programDataList
	// What ProgramData lets everybody do, whoever owns it.
	programDataList = "D:PAI(A;OICIIO;GA;;;CO)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;DCLCRPCR;;;BU)"
	// "Take Ownership" in Explorer's menu, which many guides add, gives a folder
	// to the person and this entry to whoever owns it.
	takeOwnership = "(A;;FA;;;OW)"
	person        = "S-1-5-21-1-2-3-1001"
	// Windows 10 20H2 media and Windows Sandbox put a second drive's rights on C:\.
	looseC = "O:BAG:SYD:(A;OICI;0x1301bf;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
)

func TestJudge(t *testing.T) {
	for _, test := range []struct {
		name string
		as   role
		sddl string
		fine bool
	}{
		{"drive: C:\\ as Windows makes it", driveTop, normalC, true},
		{"drive: a second drive as Windows 11 makes it", driveTop, secondDrive, true},
		{"drive: a second drive as Windows Server makes it", driveTop, serverDrive, true},
		{"drive: C:\\ from Windows 10 20H2 media", driveTop, looseC, true},
		{"drive: Windows' own app entry with full control", driveTop, normalC + "(A;OICI;FA;;;" + windowsOwnEntry + ")", true},
		{"drive: Users with full control", driveTop, normalC + "(A;OICI;FA;;;BU)", false},
		{"drive: Everyone with full control", driveTop, secondDrive + "(A;OICI;FA;;;WD)", false},
		{"drive: may delete what is in it", driveTop, normalC + "(A;;DT;;;BU)", false},
		{"drive: may change its rights", driveTop, normalC + "(A;;WD;;;BU)", false},
		{"drive: may take it over", driveTop, normalC + "(A;;WO;;;BU)", false},
		{"drive: belongs to a person", driveTop, "O:" + person + "G:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		{"drive: no access list", driveTop, "O:SYG:SY", false},

		{"folder above: Program Files", above, programFiles, true},
		{"folder above: ProgramData", above, programData, true},
		{"folder above: taken by a person", above, "O:" + person + "G:SY" + programDataList + takeOwnership, false},
		{"folder above: taken and given back", above, programData + takeOwnership, true},
		{"folder above: made on a second drive", above, secondDrive, false},
		{"folder above: only deletable", above, "O:BAG:SYD:(A;;SD;;;BU)(A;;FA;;;BA)", false},
		{"folder above: app entry with full control", above, programFiles + "(A;OICI;FA;;;" + windowsOwnEntry + ")", false},

		{"new folder: in Program Files", newFolder, programFiles, true},
		{"new folder: on C:\\", newFolder, normalC, false},
		{"new folder: on a second drive", newFolder, secondDrive, false},
		{"new folder: on a second drive of Windows Server", newFolder, serverDrive, true},

		{"our own: hardened", ours, dirSDDL, true},
		{"our own: anybody may add a file", ours, "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;;DC;;;BU)", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(test.sddl)
			if err != nil {
				t.Fatal(err)
			}
			err = judge(`X:\asked`, sd, test.as)
			var refused *Refusal
			if test.fine && err != nil || !test.fine && !errors.As(err, &refused) {
				t.Fatalf("got %v, want fine=%t", err, test.fine)
			}
			if refused != nil && (refused.Path != `X:\asked` || refused.Fault != Open) {
				t.Fatalf("refusal names %q with fault %d", refused.Path, refused.Fault)
			}
		})
	}
}

// Only the drive itself is excused from DELETE. A letter made with subst looks
// the same and stands for an ordinary folder, which can be renamed.
func TestOnlyARealDriveIsTheTop(t *testing.T) {
	system, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	letter := ""
	for c := 'Z'; c > 'D'; c-- {
		name, _ := windows.UTF16PtrFromString(string(c) + ":")
		if windows.GetDriveType(name) != windows.DRIVE_NO_ROOT_DIR {
			continue
		}
		target, _ := windows.UTF16PtrFromString(folder)
		if err := windows.DefineDosDevice(0, name, target); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = windows.DefineDosDevice(windows.DDD_REMOVE_DEFINITION, name, target) })
		letter = string(c) + `:\`
		break
	}
	for path, want := range map[string]bool{filepath.VolumeName(system) + `\`: true, system: false, letter: false} {
		if path == "" {
			t.Log("no free drive letter for the subst case")
			continue
		}
		p, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			t.Fatalf("open %s: %v", path, err)
		}
		if got := isDriveTop(h); got != want {
			t.Errorf("isDriveTop(%s) = %t, want %t", path, got, want)
		}
		_ = windows.CloseHandle(h)
	}
}

// Asks about folders that don't exist, on this machine's own drive. Nothing is
// made there.
func TestFolder(t *testing.T) {
	link := filepath.Join(t.TempDir(), "link")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", link, t.TempDir()).CombinedOutput(); err != nil {
		t.Fatalf("make a link: %v: %s", err, out)
	}
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	drive := filepath.VolumeName(programs) + `\`
	for _, test := range []struct {
		name, dir, refused string
		fault              Fault
	}{
		{"in Program Files", filepath.Join(programs, "Net Switch test"), "", 0},
		{"deeper in Program Files", filepath.Join(programs, "No such folder", "Net Switch test"), "", 0},
		{"on the drive", drive + "Net Switch test", "", 0},
		{"in a new folder on the drive", drive + `No such folder\Net Switch test`, drive + "No such folder", Open},
		{"in two new folders on the drive", drive + `No such folder\Deeper\Net Switch test`, drive + "No such folder", Open},
		{"a link", link, link, Link},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := Folder(test.dir)
			var refused *Refusal
			if test.refused == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.As(err, &refused) || refused.Path != test.refused || refused.Fault != test.fault {
				t.Fatalf("got %v, want %s refused with fault %d", err, test.refused, test.fault)
			}
		})
	}
	if err := Folder(`relative\path`); err == nil || errors.As(err, new(*Refusal)) {
		t.Fatalf("a relative path gave %v", err)
	}
}
