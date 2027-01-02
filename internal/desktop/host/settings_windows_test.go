//go:build windows

package host

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/desktop"
	"github.com/kekawia/net-switch/internal/desktop/winui"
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

// "Remove this icon", offered while Net Switch doesn't answer, leaves nothing on
// the taskbar.
func TestRemovingTheIconTakesTheSpeedsAway(t *testing.T) {
	speed, err := winui.NewTaskbarSpeed(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	u := &windowsDesktopUI{speed: speed}
	u.removeIcon()
	if u.speed != nil {
		t.Fatal("the speeds stay")
	}
	select {
	case <-speed.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the speeds were not closed")
	}
	u.choose("speedBar", true) // from the window, which still works
	u.removeIcon()
}
