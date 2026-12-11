//go:build windows

package winui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

const testInstall = `C:\Program Files\Net Switch`

func desktopIn(root, folder string) string {
	return filepath.Join(root, folder, "netswitch-desktop.exe")
}

// The new version takes the choice made for the install's most recently
// written earlier version, never one from another install or a build run
// from elsewhere, and never replaces a choice its own entry already has.
func TestTrayPlacementCarriesTheLatestChoice(t *testing.T) {
	self := desktopIn(testInstall, "app-1.0.1")
	at := func(minutes int) time.Time { return time.Date(2026, 12, 11, 8, minutes, 0, 0, time.UTC) }
	entries := []trayEntry{
		{key: "own", path: self, written: at(30)},
		{key: "0.99.19", path: desktopIn(testInstall, "app-0.99.19"), chosen: true, shown: 1, written: at(1)},
		{key: "1.0.0", path: desktopIn(testInstall, "app-1.0.0"), chosen: true, shown: 0, written: at(2)},
		{key: "other install", path: desktopIn(`D:\Apps\Net Switch`, "app-1.0.0"), chosen: true, shown: 1, written: at(20)},
		{key: "build folder", path: `C:\src\net-switch\dist\stage-0.99.21-x64\netswitch-desktop.exe`, chosen: true, shown: 1, written: at(21)},
		{key: "other program", path: filepath.Join(testInstall, "app-1.0.0", "netswitch.exe"), chosen: true, shown: 1, written: at(22)},
		{key: "no choice", path: desktopIn(testInstall, "app-0.99.21"), written: at(23)},
	}
	key, shown, ok := trayPlacement(self, entries)
	if !ok || key != "own" || shown != 0 {
		t.Fatalf("trayPlacement = %q %d %v, want the 1.0.0 entry's choice (hidden) for own", key, shown, ok)
	}

	entries[0].chosen, entries[0].shown = true, 1
	if key, shown, ok := trayPlacement(self, entries); ok {
		t.Fatalf("an entry with its own choice was given %d (key %q)", shown, key)
	}
	if key, shown, ok := trayPlacement(self, entries[1:]); ok {
		t.Fatalf("a missing own entry was given %d (key %q)", shown, key)
	}
	lone := []trayEntry{{key: "own", path: self}, entries[3], entries[4], entries[6]}
	if key, shown, ok := trayPlacement(self, lone); ok {
		t.Fatalf("with no earlier choice in this install, %q was given %d", key, shown)
	}
}

func TestOnlyAnInstalledDesktopKeepsItsPlacement(t *testing.T) {
	for path, want := range map[string]bool{
		desktopIn(testInstall, "app-1.0.1"):                              true,
		desktopIn(testInstall, "APP-1.0.1"):                              true,
		filepath.Join(testInstall, "netswitch-desktop.exe"):              false,
		`C:\src\net-switch\dist\stage-0.99.21-x64\netswitch-desktop.exe`: false,
		filepath.Join(testInstall, "app-1.0.1", "winui.test.exe"):        false,
		`C:\Users\me\AppData\Local\Temp\go-build123\b001\winui.test.exe`: false,
	} {
		if got := versionedDesktop(path); got != want {
			t.Errorf("versionedDesktop(%q) = %v, want %v", path, got, want)
		}
	}
}

// Explorer writes Program Files as FOLDERID_ProgramFiles in ExecutablePath.
func TestKnownFolderPathResolvesProgramFiles(t *testing.T) {
	programFiles := os.Getenv("ProgramFiles")
	if programFiles == "" {
		t.Skip("ProgramFiles is not set")
	}
	written := `{6D809377-6AF0-444B-8957-A3773F02200E}\Net Switch\app-1.0.0\netswitch-desktop.exe`
	if got, want := knownFolderPath(written), desktopIn(filepath.Join(programFiles, "Net Switch"), "app-1.0.0"); got != want {
		t.Fatalf("knownFolderPath = %q, want %q", got, want)
	}
	for _, plain := range []string{`C:\Tools\app.exe`, `{not a guid}\app.exe`, `{6D809377-6AF0-444B-8957-A3773F02200E`} {
		if got := knownFolderPath(plain); got != plain {
			t.Errorf("knownFolderPath(%q) = %q, want it unchanged", plain, got)
		}
	}
}

// testSettings makes a stand-in for NotifyIconSettings under HKCU\Software
// and removes it when the test ends.
func testSettings(t *testing.T) string {
	t.Helper()
	parent := fmt.Sprintf(`Software\NetSwitchTest-tray-%d-%d`, os.Getpid(), time.Now().UnixNano())
	path := parent + `\NotifyIconSettings`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.ALL_ACCESS)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	k.Close()
	t.Cleanup(func() {
		if settings, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS); err == nil {
			names, _ := settings.ReadSubKeyNames(-1)
			settings.Close()
			for _, name := range names {
				_ = registry.DeleteKey(registry.CURRENT_USER, path+`\`+name)
			}
		}
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
		_ = registry.DeleteKey(registry.CURRENT_USER, parent)
	})
	return path
}

// writeEntry records an icon the way Explorer does; shown < 0 leaves out
// IsPromoted, as for an icon nobody has placed yet.
func writeEntry(t *testing.T, settings, name, executable string, shown int) {
	t.Helper()
	k, _, err := registry.CreateKey(registry.CURRENT_USER, settings+`\`+name, registry.ALL_ACCESS)
	if err != nil {
		t.Fatalf("create entry %s: %v", name, err)
	}
	defer k.Close()
	if err := k.SetStringValue("ExecutablePath", executable); err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringValue("InitialTooltip", "Net Switch"); err != nil {
		t.Fatal(err)
	}
	if shown >= 0 {
		if err := k.SetDWordValue("IsPromoted", uint32(shown)); err != nil {
			t.Fatal(err)
		}
	}
}

func readShown(t *testing.T, settings, name string) (uint32, bool) {
	t.Helper()
	k, err := registry.OpenKey(registry.CURRENT_USER, settings+`\`+name, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open entry %s: %v", name, err)
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("IsPromoted")
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false
	}
	if err != nil {
		t.Fatalf("read IsPromoted of %s: %v", name, err)
	}
	return uint32(v), true
}

// The update case end to end, on a stand-in key: 1.0.0's icon was on the
// taskbar, and Explorer records the new version's entry only after the icon
// first shows. The new entry gets 1.0.0's choice; nothing else changes.
func TestKeepTrayPlacementGivesTheNewVersionTheOldChoice(t *testing.T) {
	programFiles := os.Getenv("ProgramFiles")
	if programFiles == "" {
		t.Skip("ProgramFiles is not set")
	}
	settings := testSettings(t)
	const folder = `{6D809377-6AF0-444B-8957-A3773F02200E}\Net Switch\`
	writeEntry(t, settings, "100", folder+`app-1.0.0\netswitch-desktop.exe`, 1)
	writeEntry(t, settings, "other", `{6D809377-6AF0-444B-8957-A3773F02200E}\Other\other.exe`, 0)
	self := desktopIn(filepath.Join(programFiles, "Net Switch"), "app-1.0.1")

	done := make(chan struct{})
	go func() {
		keepTrayPlacement(registry.CURRENT_USER, settings, self, 5*time.Second)
		close(done)
	}()
	time.Sleep(400 * time.Millisecond)
	writeEntry(t, settings, "101", folder+`app-1.0.1\netswitch-desktop.exe`, -1)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("keepTrayPlacement did not finish")
	}
	if shown, chosen := readShown(t, settings, "101"); !chosen || shown != 1 {
		t.Fatalf("new version's entry: IsPromoted %d (set %v), want 1", shown, chosen)
	}
	if shown, _ := readShown(t, settings, "100"); shown != 1 {
		t.Fatalf("1.0.0's entry changed to %d", shown)
	}
	if shown, chosen := readShown(t, settings, "other"); !chosen || shown != 0 {
		t.Fatalf("another program's entry changed to %d (set %v)", shown, chosen)
	}

	// A choice made for the new version itself stays.
	writeEntry(t, settings, "101", folder+`app-1.0.1\netswitch-desktop.exe`, 0)
	keepTrayPlacement(registry.CURRENT_USER, settings, self, time.Second)
	if shown, _ := readShown(t, settings, "101"); shown != 0 {
		t.Fatalf("a choice made for the new version was replaced with %d", shown)
	}

	// Where the key doesn't exist (Windows 10), it returns at once.
	start := time.Now()
	keepTrayPlacement(registry.CURRENT_USER, settings+`\missing`, self, 5*time.Second)
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("waited %v for a key that doesn't exist", waited)
	}
}

// keepPlacement runs once, when Explorer first takes the icon: not while the
// taskbar refuses it, and not again after the taskbar restarts, since
// Explorer keeps the entry by program path.
func TestTrayIconKeepsPlacementOnceExplorerShowsIt(t *testing.T) {
	explorer := installFakeExplorer(t)
	var runs atomic.Int32
	saved := keepPlacement
	keepPlacement = func() { runs.Add(1) }
	t.Cleanup(func() { keepPlacement = saved })

	explorer.setBusy(true)
	loop, tray := startTestTray(t)
	if n := runs.Load(); n != 0 {
		t.Fatalf("ran %d times while the taskbar refused the icon", n)
	}
	explorer.setBusy(false)
	updateTray(t, tray, 1)
	if n := runs.Load(); n != 1 {
		t.Fatalf("ran %d times once the icon showed, want 1", n)
	}
	updateTray(t, tray, 2)
	explorer.restart()
	sendTaskbarCreated(t, loop)
	updateTray(t, tray, 3)
	if n := runs.Load(); n != 1 {
		t.Fatalf("ran %d times after updates and a taskbar restart, want 1", n)
	}
}
