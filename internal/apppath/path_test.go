package apppath

import (
	"regexp"
	"testing"
)

func TestRevisionSuffixAndBuildHashFolders(t *testing.T) {
	sameGroups := [][]string{
		{
			`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`,
			`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MsMpEng.exe`,
			`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10\MsMpEng.exe`,
		},
		{
			`C:\Users\User\AppData\Roaming\Vendor\cli-tool\2.1.330\9424831ad51c\tool.exe`,
			`C:\Users\User\AppData\Roaming\Vendor\cli-tool\2.1.331\8ceec14ae60c\tool.exe`,
			`C:\Users\User\AppData\Roaming\Vendor\cli-tool\2.1.345\a93061786b48\tool.exe`,
			`C:\Users\User\AppData\Roaming\Vendor\cli-tool\2.1.352\5edfc5887702\tool.exe`,
		},
	}
	for _, group := range sameGroups {
		first := Key(group[0])
		for _, p := range group[1:] {
			if got := Key(p); got != first {
				t.Fatalf("Key(%q) = %q, want %q", p, got, first)
			}
		}
	}

	if got, want := Key(`C:\Users\User\AppData\Roaming\Vendor\cli-tool\2.1.352\5edfc5887702\tool.exe`),
		`c:\users\user\appdata\roaming\vendor\cli-tool\*\*\tool.exe`; got != want {
		t.Fatalf("version+hash key = %q, want %q", got, want)
	}
	if got, want := Key(`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`),
		`c:\programdata\microsoft\windows defender\platform\*\msmpeng.exe`; got != want {
		t.Fatalf("Defender key = %q, want %q", got, want)
	}

	// Non-numeric suffixes and standalone hex folders not after a version stay literal.
	unchanged := []string{
		`C:\Tools\1.2-beta\tool.exe`,
		`C:\Apps\5edfc5887702\app.exe`,
		`C:\Apps\1.2.3\bin\app.exe`,
		`C:\Apps\1.2.3\5edfc5887702.exe`,
	}
	for _, p := range unchanged {
		got := Key(p)
		if got == `c:\apps\*\app.exe` || got == `c:\apps\*\*\app.exe` || got == `c:\tools\*\tool.exe` {
			t.Fatalf("unexpectedly wildcarded %q -> %q", p, got)
		}
	}

	// Pattern still compiles and matches updated paths for both new rules.
	reHash := regexp.MustCompile(Pattern(`C:\Users\User\AppData\Roaming\Vendor\cli-tool\2.1.330\9424831ad51c\tool.exe`, Windows))
	if !reHash.MatchString(`C:\Users\User\AppData\Roaming\Vendor\cli-tool\2.1.352\5edfc5887702\tool.exe`) {
		t.Fatal("version+hash pattern did not match updated path")
	}
	reDef := regexp.MustCompile(Pattern(`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`, Windows))
	if !reDef.MatchString(`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MsMpEng.exe`) {
		t.Fatal("Defender pattern did not match updated revision path")
	}
}
