//go:build windows

package winui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Windows 11 remembers whether a notification icon shows on the taskbar or
// under the ^ menu per program path, in HKCU\Control Panel\NotifyIconSettings:
// one subkey per icon with the program's ExecutablePath (a known folder
// written as its GUID, as in {6D809377-...}\Net Switch\app-1.0.0\...) and,
// once a choice exists, IsPromoted (1 on the taskbar, 0 under ^). Each Net
// Switch version runs from its own app-<version> folder, so after every update
// Windows saw a new program and put its icon under ^. On the owner's PC the
// icon was dragged back by hand after the 0.99.19 and 1.0.0 installs, and a
// trial install of 0.99.21 on 2026-12-11 hid it again.
//
// A new version's entry has no IsPromoted until a choice is made. Then the
// choice made for this install's newest earlier version carries over. Windows
// applies the value at once. An entry that already has a choice is never
// changed, and nothing happens where the key doesn't exist (Windows 10).
const notifyIconSettingsKey = `Control Panel\NotifyIconSettings`

// keepPlacement runs once per process, after Explorer first accepts the icon.
// Tests replace it.
var keepPlacement = func() {
	self, err := os.Executable()
	if err != nil || !versionedDesktop(self) {
		return
	}
	go keepTrayPlacement(registry.CURRENT_USER, notifyIconSettingsKey, self, 10*time.Second)
}

type trayEntry struct {
	key     string
	path    string // with its known folder resolved
	chosen  bool   // IsPromoted exists
	shown   uint32
	written time.Time
}

// versionedDesktop reports whether exe is the window program inside an
// install's app-<version> folder. Builds run from anywhere else, like a test
// binary or a development folder, are left alone.
func versionedDesktop(exe string) bool {
	return strings.EqualFold(filepath.Base(exe), "netswitch-desktop.exe") &&
		strings.HasPrefix(strings.ToLower(filepath.Base(filepath.Dir(exe))), "app-")
}

// trayPlacement picks the choice to give self's entry: the one made for the
// most recently written entry of another version of the same install. It
// returns false when self's entry is missing or already has a choice, or when
// no earlier version has one.
func trayPlacement(self string, entries []trayEntry) (key string, shown uint32, ok bool) {
	root := filepath.Dir(filepath.Dir(self))
	var own *trayEntry
	var latest *trayEntry
	for i := range entries {
		e := &entries[i]
		if strings.EqualFold(e.path, self) {
			own = e
			continue
		}
		if !e.chosen || !versionedDesktop(e.path) || !strings.EqualFold(filepath.Dir(filepath.Dir(e.path)), root) {
			continue
		}
		if latest == nil || e.written.After(latest.written) {
			latest = e
		}
	}
	if own == nil || own.chosen || latest == nil {
		return "", 0, false
	}
	return own.key, latest.shown, true
}

// knownFolderPath turns ExecutablePath's leading {GUID} into its folder.
func knownFolderPath(path string) string {
	end := strings.IndexByte(path, '}')
	if !strings.HasPrefix(path, "{") || end < 0 {
		return path
	}
	guid, err := windows.GUIDFromString(path[:end+1])
	if err != nil {
		return path
	}
	folder, err := windows.KnownFolderPath((*windows.KNOWNFOLDERID)(&guid), 0)
	if err != nil {
		return path
	}
	return folder + path[end+1:]
}

func readTrayEntries(settings registry.Key) ([]trayEntry, error) {
	names, err := settings.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	entries := make([]trayEntry, 0, len(names))
	for _, name := range names {
		k, err := registry.OpenKey(settings, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		path, _, err := k.GetStringValue("ExecutablePath")
		if err == nil {
			e := trayEntry{key: name, path: knownFolderPath(path)}
			if v, _, err := k.GetIntegerValue("IsPromoted"); err == nil {
				e.chosen, e.shown = true, uint32(v)
			}
			if info, err := k.Stat(); err == nil {
				e.written = info.ModTime()
			}
			entries = append(entries, e)
		}
		k.Close()
	}
	return entries, nil
}

// keepTrayPlacement waits up to limit for Explorer to record self's icon, then
// gives the entry the earlier version's choice if it has none.
func keepTrayPlacement(root registry.Key, path, self string, limit time.Duration) {
	deadline := time.Now().Add(limit)
	for {
		if done := applyTrayPlacement(root, path, self); done || time.Now().After(deadline) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// applyTrayPlacement reports whether there is nothing left to wait for: the
// settings key is missing, or self's entry exists (whether or not it took an
// earlier choice).
func applyTrayPlacement(root registry.Key, path, self string) bool {
	settings, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return true
	}
	defer settings.Close()
	entries, err := readTrayEntries(settings)
	if err != nil {
		return true
	}
	found := false
	for _, e := range entries {
		if strings.EqualFold(e.path, self) {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	key, shown, ok := trayPlacement(self, entries)
	if !ok {
		return true
	}
	if k, err := registry.OpenKey(settings, key, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
		// Explorer may have recorded a choice since the read.
		if _, _, err := k.GetIntegerValue("IsPromoted"); errors.Is(err, registry.ErrNotExist) {
			_ = k.SetDWordValue("IsPromoted", shown)
		}
		k.Close()
	}
	return true
}
