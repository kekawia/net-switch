//go:build windows

package winui

import (
	"testing"

	"github.com/kekawia/net-switch/internal/desktop"
)

func TestTrayMenuOpensSettings(t *testing.T) {
	installFakeExplorer(t)
	loop, err := StartLoop("Net Switch test tray settings")
	if err != nil {
		t.Fatal(err)
	}
	defer loop.Close()
	opened := 0 // the UI thread's
	tray, err := NewTrayIcon(loop, TrayCallbacks{OnOpenSettings: func() { opened++ }})
	if err != nil {
		t.Fatal(err)
	}
	defer tray.Close()
	_ = loop.Do(func() error { _, _ = loop.handleMessage(loop.trayHwnd, wmCommand, cmdTraySettings, 0); return nil })
	if opened != 1 {
		t.Fatalf("Settings opened %d times", opened)
	}
}

func TestTrayPictureFollowsTheSpeeds(t *testing.T) {
	installFakeExplorer(t)
	_, tray := startTestTray(t)
	for _, speed := range []float64{1, 9000} {
		updateTray(t, tray, speed)
		if want := desktop.IconSignature(trayViewAt(speed)); tray.lastSig != want {
			t.Fatalf("the picture is %q, want %q", tray.lastSig, want)
		}
	}
}
