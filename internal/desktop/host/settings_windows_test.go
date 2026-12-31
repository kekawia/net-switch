//go:build windows

package host

import (
	"path/filepath"
	"testing"

	"github.com/kekawia/net-switch/internal/desktop"
)

// A choice in the icon's menu is saved with the other ones as they were.
func TestTrayChoicesAreSaved(t *testing.T) {
	file := filepath.Join(t.TempDir(), "Net Switch", "tray-settings.json")
	u := &windowsDesktopUI{settings: desktop.LoadTraySettings(file), settingsPath: file}
	numbers := func(s *desktop.TraySettings) { s.SpeedNumbers = !s.SpeedNumbers }
	notices := func(s *desktop.TraySettings) { s.LineNotifications = !s.LineNotifications }
	for i, step := range []struct {
		change func(*desktop.TraySettings)
		want   desktop.TraySettings
	}{
		{numbers, desktop.TraySettings{LineNotifications: true, SpeedNumbers: true}},
		{notices, desktop.TraySettings{SpeedNumbers: true}},
		{numbers, desktop.TraySettings{}},
	} {
		u.changeSettings(step.change)
		if got := desktop.LoadTraySettings(file); got != step.want || u.settings != step.want {
			t.Fatalf("step %d: saved %+v, in use %+v, want %+v", i, got, u.settings, step.want)
		}
	}
}
