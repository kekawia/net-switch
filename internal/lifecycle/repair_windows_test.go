package lifecycle

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/service"
	"github.com/kekawia/net-switch/internal/updates"
	"golang.org/x/sys/windows"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		name, _ := filepath.Rel(root, path)
		files[filepath.ToSlash(name)] = string(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func makeReadOnly(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0444); err != nil {
		t.Fatal(err)
	}
}

// Everything that can be wrong with an installed version at once. The engine is
// held open the way Windows holds a program that runs, so touching it fails.
func TestMatchTree(t *testing.T) {
	stage, version := t.TempDir(), t.TempDir()
	want := map[string]string{
		"netswitch-engine.exe": "engine", "netswitch.exe": "control", "netswitchctl.exe": "helper",
		"assets/net-switch.ico": "icon", "docs/user-guide.md": "guide", "licenses/go.txt": "license",
	}
	writeTree(t, stage, want)
	writeTree(t, version, map[string]string{
		"netswitch-engine.exe":               "engine",  // right, and running
		"netswitch.exe":                      "damaged", // netswitchctl.exe is missing
		"assets":                             "a file where a folder belongs",
		"docs/user-guide.md/x":               "a folder where a file belongs",
		"licenses/go.txt":                    "damaged and read-only",
		"netswitch.exe.0123456789abcdef.tmp": "left by an interrupted repair",
		"netswitch-engine.bak":               "put there by somebody",
		"old/deeper/file.txt":                "a folder that doesn't belong",
	})
	makeReadOnly(t, filepath.Join(version, "licenses", "go.txt"))
	makeReadOnly(t, filepath.Join(version, "netswitch-engine.bak"))
	name, err := windows.UTF16PtrFromString(filepath.Join(version, "netswitch-engine.exe"))
	if err != nil {
		t.Fatal(err)
	}
	running, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(running)
	if err := matchTree(stage, version); err != nil {
		t.Fatal(err)
	}
	if got := readTree(t, version); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, err := os.Stat(filepath.Join(version, "old")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the extra folder is still there: %v", err)
	}
	gone := filepath.Join(t.TempDir(), "gone")
	if err := matchTree(stage, gone); err != nil || !reflect.DeepEqual(readTree(t, gone), want) {
		t.Fatalf("a folder that was gone isn't back: %v", err)
	}
}

// Without the file that names the version in use, or with a damaged one, no
// version may be deleted on a guess.
func TestVersionInUse(t *testing.T) {
	root := t.TempDir()
	version := filepath.Join(root, "app-1.0.0")
	marker := filepath.Join(root, "current")
	for _, test := range []struct {
		name, marker string
		want         bool
	}{
		{"named", "app-1.0.0\n", true},
		{"another one named", "app-1.1.0\n", false},
		{"damaged", "\x00\x00\x00", true},
	} {
		if err := os.WriteFile(marker, []byte(test.marker), 0600); err != nil {
			t.Fatal(err)
		}
		if got := versionInUse(root, version); got != test.want {
			t.Errorf("%s: got %t", test.name, got)
		}
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if versionInUse(root, version) {
		t.Error("no file, and no service runs from here")
	}
}

func TestReadOnlyFilesDontStopReplacingAndDeleting(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"new": "new", "old": "old", "tree/deeper/file": "x"})
	old := filepath.Join(dir, "old")
	makeReadOnly(t, old)
	if err := durableRename(filepath.Join(dir, "new"), old); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(old); err != nil || string(got) != "new" {
		t.Fatalf("got %q: %v", got, err)
	}

	// Explorer shows the folder while it is thrown away and made again.
	tree := filepath.Join(dir, "tree")
	makeReadOnly(t, filepath.Join(tree, "deeper", "file"))
	name, err := windows.UTF16PtrFromString(tree)
	if err != nil {
		t.Fatal(err)
	}
	watching, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(watching)
	if err := removeNoFollowTree(tree); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(tree, 0755); err != nil {
		t.Fatalf("make it again: %v", err)
	}
}

// Runs as the program that another account has open in the test below.
func TestStayOpen(t *testing.T) {
	if os.Getenv("NETSWITCH_TEST_STAY_OPEN") != "1" {
		t.Skip("only started by TestReplaceProgramWhileItRuns")
	}
	time.Sleep(time.Minute)
}

func TestReplaceProgramWhileItRuns(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	program, next := filepath.Join(dir, "netswitch-desktop.exe"), filepath.Join(dir, "next.exe")
	if err := copyNoFollowFile(self, program); err != nil {
		t.Fatal(err)
	}
	writeTree(t, dir, map[string]string{"next.exe": "the new launcher"})
	running := exec.Command(program, "-test.run=^TestStayOpen$")
	running.Env = append(os.Environ(), "NETSWITCH_TEST_STAY_OPEN=1")
	if err := running.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = running.Process.Kill(); _ = running.Wait() })
	if err := copyNoFollowFile(next, program); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("a running program can be replaced directly now (%v), so replaceProgram isn't needed", err)
	}
	if err := replaceProgram(next, program); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(program); err != nil || string(got) != "the new launcher" {
		t.Fatalf("got %q: %v", got, err)
	}
	if aside, _ := filepath.Glob(program + ".*.old"); len(aside) != 1 {
		t.Fatalf("the running one is at %v", aside)
	}
	if err := replaceProgram(filepath.Join(dir, "missing.exe"), program); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing source gave %v", err)
	}
}

// 2026-12-25: a virus scanner had the program open that had just been started,
// and replacing it failed with "Access is denied".
func TestReplaceProgramWaitsForAVirusScanner(t *testing.T) {
	dir := t.TempDir()
	program, next := filepath.Join(dir, "netswitch-desktop.exe"), filepath.Join(dir, "next.exe")
	writeTree(t, dir, map[string]string{"netswitch-desktop.exe": "the old launcher", "next.exe": "the new launcher"})
	name, err := windows.UTF16PtrFromString(program)
	if err != nil {
		t.Fatal(err)
	}
	scanner, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceProgramNow(next, program); err == nil {
		windows.CloseHandle(scanner)
		t.Fatal("a file somebody has open can be replaced at once now, so nothing has to wait")
	}
	time.AfterFunc(300*time.Millisecond, func() { windows.CloseHandle(scanner) })
	if err := replaceProgram(next, program); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(program); err != nil || string(got) != "the new launcher" {
		t.Fatalf("got %q: %v", got, err)
	}
}

// Control won't start with a record like that, whatever is installed over it.
func TestCloseFailedUpdate(t *testing.T) {
	data := t.TempDir()
	appDir := filepath.Join(t.TempDir(), "Net Switch")
	previous := Config{Directory: filepath.Join(appDir, "app-1.0.0"), Data: data, Mode: "tun"}
	path := func(file string) string {
		return windows.ComposeCommandLine([]string{filepath.Join(previous.Directory, file), "service", "--data", data})
	}
	record := updateJournal{
		Status: updates.Status{Operation: strings.Repeat("ab", 32), Phase: "failed", Version: "1.1.0", PreviousVersion: "1.0.0"},
		AppDir: appDir, Data: data, Architecture: "x64", Previous: previous, Owner: Owner{User: "S-1-5-21-1"}, Captured: true,
		PreviousInstaller: keptInstaller{Version: "1.0.0", Architecture: "x64"},
		ServicePaths:      map[string]string{service.Control: path("netswitch.exe"), service.Engine: path("netswitch-engine.exe")},
	}
	journal := filepath.Join(data, "update-journal.json")
	for _, test := range []struct {
		name   string
		change func(*updateJournal)
		raw    string
		stays  bool
	}{
		{name: "could not go back"},
		{name: "unreadable", raw: "{"},
		{name: "finished", change: func(j *updateJournal) { j.Status.Phase = "complete" }, stays: true},
		{name: "went back", change: func(j *updateJournal) { j.Status.Phase = "rolled-back" }, stays: true},
		{name: "still to be recovered", change: func(j *updateJournal) { j.Status.Phase = "rolling-back" }, stays: true},
		{name: "failed before it touched anything", change: func(j *updateJournal) { j.Captured = false }, stays: true},
	} {
		j := record
		if test.change != nil {
			test.change(&j)
		}
		raw, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		if test.raw != "" {
			raw = []byte(test.raw)
		} else if _, err := func() (updateJournal, error) {
			if err := os.WriteFile(journal, raw, 0600); err != nil {
				return j, err
			}
			return readUpdateJournal(data)
		}(); err != nil {
			t.Fatalf("%s: the test's record is not a valid one: %v", test.name, err)
		}
		for _, name := range []string{journal, journal + ".bak"} {
			if err := os.WriteFile(name, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := closeFailedUpdate(data); err != nil {
			t.Fatal(err)
		}
		_, err = readUpdateJournal(data)
		if test.stays != (err == nil) || !test.stays && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: stays=%t, afterwards %v", test.name, test.stays, err)
		}
	}
	if err := os.Remove(journal); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(journal + ".bak"); err != nil {
		t.Fatal(err)
	}
	if err := closeFailedUpdate(data); err != nil {
		t.Fatalf("no record: %v", err)
	}
}
