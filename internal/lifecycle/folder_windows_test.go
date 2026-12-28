package lifecycle

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kekawia/net-switch/internal/control"
	"github.com/kekawia/net-switch/internal/wintrust"
	"golang.org/x/sys/windows"
)

// Only the Windows drive and its own folders come locked, so only there did
// somebody change them. A second drive is open from the day it is formatted.
func TestInWords(t *testing.T) {
	windowsDrive := filepath.VolumeName(DefaultData()) + `\`
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	const changed = " Windows doesn't come that way, so a tool or a guide probably changed it."
	for _, test := range []struct {
		refused wintrust.Refusal
		want    string
	}{
		{wintrust.Refusal{Path: `X:\Games`, Fault: wintrust.Open}, `Any program on this PC can change X:\Games, so a harmful one could replace Net Switch's files.`},
		{wintrust.Refusal{Path: `X:\`, Fault: wintrust.Open}, `Any program on this PC can change the X: drive itself, so a harmful one could replace Net Switch's files.`},
		{wintrust.Refusal{Path: windowsDrive, Fault: wintrust.Open}, `Any program on this PC can change the ` + filepath.VolumeName(windowsDrive) + ` drive itself, so a harmful one could replace Net Switch's files.` + changed},
		{wintrust.Refusal{Path: filepath.Dir(DefaultData()), Fault: wintrust.Open}, `Any program on this PC can change ` + filepath.Dir(DefaultData()) + `, so a harmful one could replace Net Switch's files.` + changed},
		{wintrust.Refusal{Path: programs, Fault: wintrust.Open}, `Any program on this PC can change ` + programs + `, so a harmful one could replace Net Switch's files.` + changed},
		{wintrust.Refusal{Path: `X:\`, Fault: wintrust.NoRights}, `The X: drive can't protect files, because it's formatted as exFAT or FAT32, so a harmful program could replace Net Switch's files.`},
		{wintrust.Refusal{Path: `X:\Moved`, Fault: wintrust.Link}, `X:\Moved is a link to another folder, and Net Switch needs a real one.`},
	} {
		if got := inWords(&test.refused); got != test.want {
			t.Errorf("%s:\n got %s\nwant %s", test.refused.Path, got, test.want)
		}
	}
}

// Setup gives a folder back to the account that Windows gave it to, so this
// machine's own folders say who that is. It never touches any other folder.
func TestWindowsOwner(t *testing.T) {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Dir(DefaultData())
	for _, dir := range []string{data, programs, filepath.VolumeName(data) + `\`} {
		sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, err := sd.Owner()
		if err != nil {
			t.Fatal(err)
		}
		if got := windowsOwner(strings.ToLower(dir)); got != owner.String() {
			t.Errorf("%s would go to %q, and here it belongs to %s", dir, got, owner)
		}
	}
	for _, dir := range []string{DefaultData(), filepath.Join(programs, "Net Switch"), filepath.VolumeName(data) + `\Program`, `X:\`, t.TempDir()} {
		if got := windowsOwner(dir); got != "" {
			t.Errorf("%s would go to %s", dir, got)
		}
	}
	const want = `Any program can change it. How to fix it: run the installer yourself and choose "Fix it for me", or see ` + folderHelp
	if got := (&folderProblem{words: "Any program can change it.", canFix: true}).Error(); got != want {
		t.Errorf("a quiet install says %s", got)
	}
}

// Update now names a folder that was opened up while Net Switch ran. The folder
// this machine keeps the test's files in belongs to a person, so it will do.
func TestUpdateNamesTheFolderInTheWay(t *testing.T) {
	if !Administrator() {
		t.Skip("only an administrator gets as far as looking at the folder")
	}
	u := &controlUpdater{ctx: t.Context(), config: Config{Data: filepath.Join(t.TempDir(), "Net Switch")}}
	err := u.Start(t.Context(), "99.0.0")
	var words *control.ClientError
	if !errors.As(err, &words) || !strings.HasPrefix(words.Message, "Any program on this PC can change ") || !strings.HasSuffix(words.Message, " Download the installer and run it: it can put that right, and it updates Net Switch too.") {
		t.Fatalf("the window would say: %v", err)
	}
}

// Installing locks the whole folder, so one with somebody's own files in it is
// no place for Net Switch. What it left there itself doesn't count.
func TestWouldLockFiles(t *testing.T) {
	for _, test := range []struct {
		name  string
		files []string
		want  bool
	}{
		{"empty", nil, false},
		{"saved games", []string{"save.txt"}, true},
		{"installed", []string{"current", "notes.txt"}, false},
		{"0.3", []string{"server.mjs", "lib"}, false},
		{"interrupted repair", []string{"app-1.2.4", "assets", "updates", "netswitch-desktop.exe", "netswitch-desktop.exe.0a.old", "unins000.dat"}, false},
	} {
		dir := t.TempDir()
		for _, name := range test.files {
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0644); err != nil {
				t.Fatal(err)
			}
		}
		if got := wouldLockFiles(dir); got != test.want {
			t.Errorf("%s: %t", test.name, got)
		}
	}
	// Only administrators can change these already.
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if dir := filepath.Dir(system); wouldLockFiles(dir) {
		t.Errorf("%s counts as a folder with somebody's files", dir)
	}
}

// Installers that people already have open this address, so the heading stays.
func TestFolderHelpExists(t *testing.T) {
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, anchor, _ := strings.Cut(folderHelp, "#")
	for line := range strings.Lines(string(guide)) {
		heading := strings.TrimSpace(strings.TrimLeft(line, "#"))
		if strings.HasPrefix(line, "#") && strings.ReplaceAll(strings.ToLower(strings.ReplaceAll(heading, ":", "")), " ", "-") == anchor {
			return
		}
	}
	t.Fatalf("docs/user-guide.md has no heading for #%s", anchor)
}

// Setup asks about the folder somebody picked and gets one that works back. The
// test's own folder belongs to its user, so it is never fit.
func TestCheckFolder(t *testing.T) {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	usual := filepath.Join(programs, "Net Switch")
	answer := filepath.Join(t.TempDir(), "answer.txt")
	if err := CheckFolder(usual, DefaultData(), answer); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(answer); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a good folder got an answer: %v", err)
	}

	open := t.TempDir()
	picked := filepath.Join(open, "Net Switch")
	err = CheckFolder(picked, DefaultData(), answer)
	if err == nil || !strings.HasSuffix(err.Error(), " Install it in "+usual+" instead.") {
		t.Fatalf("got %v", err)
	}
	got, err := os.ReadFile(answer)
	want := "PROBLEM=Any program on this PC can change " + open + ", so a harmful one could replace Net Switch's files.\nFIX=\nINSTEAD=" + usual + "\nHELP=" + folderHelp + "\n"
	if err != nil || string(got) != want {
		t.Fatalf("got %q (%v), want %q", got, err, want)
	}

	// Setup hides the folder page when a version is there already.
	if err := os.Mkdir(picked, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(picked, "server.mjs"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := checkInstallFolder(picked, DefaultData()); err == nil || !strings.Contains(err.Error(), " Uninstall the version that's there first, then install this one in "+usual+".") {
		t.Fatalf("got %v", err)
	}

	// No folder helps while the services' data isn't safe.
	if err := checkInstallFolder(usual, filepath.Join(open, "data")); err == nil || !strings.HasSuffix(err.Error(), " How to fix it: "+folderHelp) {
		t.Fatalf("got %v", err)
	}
}
