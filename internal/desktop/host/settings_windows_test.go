//go:build windows

package host

import (
	"path/filepath"
	"testing"

	"github.com/kekawia/net-switch/internal/desktop"
)

// A choice in the window's Settings is saved with the other ones as they were.
func TestTrayChoicesAreSaved(t *testing.T) {
	file := filepath.Join(t.TempDir(), "Net Switch", "tray-settings.json")
	u := &windowsDesktopUI{settings: desktop.LoadTraySettings(file), settingsPath: file}
	for i, step := range []struct {
		name string
		on   bool
		want desktop.TraySettings
	}{
		{"speedBar", true, desktop.TraySettings{LineNotifications: true, SpeedBar: true}},
		{"lineNotifications", false, desktop.TraySettings{SpeedBar: true}},
		{"something else", true, desktop.TraySettings{SpeedBar: true}},
		{"speedBar", false, desktop.TraySettings{}},
	} {
		u.choose(step.name, step.on)
		if got := desktop.LoadTraySettings(file); got != step.want || u.settings != step.want {
			t.Fatalf("step %d: saved %+v, in use %+v, want %+v", i, got, u.settings, step.want)
		}
		if got := u.choices(); got["speedBar"] != step.want.SpeedBar || got["lineNotifications"] != step.want.LineNotifications {
			t.Fatalf("step %d: the window hears %v, want %+v", i, got, step.want)
		}
	}
}
