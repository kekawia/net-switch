package wintrust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

const system = "S-1-5-18"

// What people's tools and guides do to Windows' own folders, and what is left of
// it afterwards. Rights that aren't dangerous stay, and so does everything the
// folder passes on to new files (IO).
func TestSecured(t *testing.T) {
	for _, test := range []struct {
		name        string
		as          role
		owner       string
		sddl, fixed string
	}{
		{"taken by a person", above, system,
			"O:" + person + "G:SY" + programDataList,
			programData},
		{"taken from Explorer's menu", above, system,
			"O:" + person + "G:SY" + programDataList + takeOwnership,
			programData + takeOwnership},
		{"C:\\ taken from Explorer's menu", driveTop, TrustedInstaller,
			strings.Replace(normalC, "O:"+TrustedInstaller, "O:"+person, 1) + takeOwnership,
			normalC + takeOwnership},
		{"full control for a person as well", above, system,
			"O:" + person + "G:SY" + programDataList + "(A;OICI;FA;;;" + person + ")",
			programData + "(A;OICIIO;FA;;;" + person + ")(A;;0x1201bf;;;" + person + ")"},
		{"C:\\ with full control for Users", driveTop, TrustedInstaller,
			normalC + "(A;OICI;FA;;;BU)",
			normalC + "(A;OICIIO;FA;;;BU)(A;;0x1301bf;;;BU)"},
		{"full control for Everyone, on this folder only", above, TrustedInstaller,
			programFiles + "(A;;FA;;;WD)",
			programFiles + "(A;;0x1201bf;;;WD)"},
		{"everything handed down from an opened C:\\", above, system,
			"O:SYG:SYD:AI(D;OICIID;DC;;;BG)(A;OICIID;FA;;;WD)(A;OICIID;FA;;;SY)",
			"O:SYG:SYD:PAI(D;OICI;DC;;;BG)(A;OICIIO;FA;;;WD)(A;;0x1201bf;;;WD)(A;OICI;FA;;;SY)"},
		{"nothing but one entry", above, system, "O:SYG:SYD:PAI(A;;FA;;;WD)", "O:SYG:SYD:PAI(A;;0x1201bf;;;WD)"},
		{"nothing wrong", above, system, programData, programData},

		{"no list, which lets everybody do everything", above, system, "O:SYG:SYD:NO_ACCESS_CONTROL", ""},
		{"an entry with a condition", above, system, programData + "(XA;;FA;;;BU;(Member_of {SID(BA)}))", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(test.sddl)
			if err != nil {
				t.Fatal(err)
			}
			got, err := secured(`X:\asked`, sd, test.as, test.owner)
			if test.fixed == "" {
				if err == nil {
					t.Fatalf("made %s of it", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// AR asks Windows to keep AI when this is set on a folder.
			if want := strings.Replace(test.fixed, "D:PAI", "D:PARAI", 1); got.String() != want {
				t.Fatalf("\n got %s\nwant %s", got, want)
			}
			if err := judge(`X:\asked`, got, test.as); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// On a real folder, which belongs to the person running the test at first. What
// is in it stays as it was, and so do the rights that new files in it get.
func TestSecure(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("giving a folder to Windows requires elevation")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := user.User.Sid.String()
	for name, sddl := range map[string]string{
		"its owner":                 "O:" + me + programDataList,
		"its owner's own entry":     "O:" + me + programDataList + takeOwnership,
		"an entry for the person":   "O:" + me + programDataList + "(A;OICI;FA;;;" + me + ")",
		"an entry for everybody":    "O:" + me + programDataList + "(A;OICI;FA;;;WD)",
		"nothing but that entry":    "O:" + me + "D:PAI(A;OICI;FA;;;WD)",
		"rights from further above": "O:" + me + "D:AI(A;OICIID;FA;;;WD)(A;OICIID;FA;;;SY)",
		// As in Program Files, where administrators can't change that by right.
		"Windows owns it, and administrators may not change it": "O:SYD:PAI(A;OICI;0x1301bf;;;BA)(A;OICI;0x1301bf;;;WD)",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			setRights(t, dir, sddl)
			was := rights(t, dir)
			before := filepath.Join(dir, "before")
			if err := os.WriteFile(before, nil, 0644); err != nil {
				t.Fatal(err)
			}
			kept := rights(t, before)
			if Path(dir, true) == nil {
				t.Fatal("the folder passes already")
			}
			if !CanSecure(dir, system) {
				t.Fatal("says it can't be corrected")
			}
			if got := rights(t, dir); got != was {
				t.Fatalf("only asking changed the folder:\n was %s\n now %s", was, got)
			}

			old, err := Secure(dir, system)
			if err != nil {
				t.Fatal(err)
			}
			if old != was {
				t.Errorf("says it had\n %s, not\n %s", old, was)
			}
			if err := Path(dir, true); err != nil {
				t.Fatalf("still refused: %v (%s)", err, rights(t, dir))
			}
			if got := rights(t, dir); !strings.HasPrefix(got, "O:SYD:PAI(") {
				t.Errorf("the folder has %s", got)
			}
			if got := rights(t, before); got != kept {
				t.Errorf("a file in it changed:\n was %s\n now %s", kept, got)
			}
			after := filepath.Join(dir, "after")
			if err := os.WriteFile(after, nil, 0644); err != nil {
				t.Fatal(err)
			}
			_, had, _ := strings.Cut(kept, "(")
			if _, got, _ := strings.Cut(rights(t, after), "("); got != had {
				t.Errorf("a new file gets other rights:\n was %s\n now %s", had, got)
			}
		})
	}
}

func rights(t *testing.T, path string) string {
	t.Helper()
	h, sd, err := open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	return sd.String()
}

func setRights(t *testing.T, path, sddl string) {
	t.Helper()
	enableOwnershipPrivileges()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := open(path, windows.WRITE_DAC|windows.WRITE_OWNER)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := windows.SetKernelObjectSecurity(h, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, sd); err != nil {
		t.Fatal(err)
	}
}
