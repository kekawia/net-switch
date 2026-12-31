//go:build windows

package winui

import (
	"sync"
	"testing"

	"github.com/kekawia/net-switch/internal/desktop"
	"golang.org/x/sys/windows"
)

// fakeExplorer stands in for the taskbar behind shellNotify. While busy it
// refuses every call, as Shell_NotifyIcon does when the taskbar doesn't answer
// within its few-second limit, and it never adds an icon it already has.
type fakeExplorer struct {
	mu    sync.Mutex
	busy  bool
	icons map[uint32]*fakeIcon
}

type fakeIcon struct {
	tip     string
	showTip bool // Windows shows the tip itself
	balloon string
	version uint32
}

func installFakeExplorer(t *testing.T) *fakeExplorer {
	t.Helper()
	f := &fakeExplorer{icons: map[uint32]*fakeIcon{}}
	saved := shellNotify
	shellNotify = f.notify
	t.Cleanup(func() { shellNotify = saved })
	return f
}

func (f *fakeExplorer) notify(message uint32, data *notifyIconDataW) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy {
		return false
	}
	icon := f.icons[data.uID]
	switch message {
	case nimAdd:
		if icon != nil {
			return false
		}
		icon = &fakeIcon{}
		f.icons[data.uID] = icon
	case nimModify, nimSetVersion:
		if icon == nil {
			return false
		}
	case nimDelete:
		if icon == nil {
			return false
		}
		delete(f.icons, data.uID)
		return true
	default:
		return false
	}
	if message == nimSetVersion {
		icon.version = data.uVersion
		return true
	}
	icon.showTip = data.uFlags&nifShowTip != 0
	if data.uFlags&nifTip != 0 {
		icon.tip = windows.UTF16ToString(data.szTip[:])
	}
	if data.uFlags&nifInfo != 0 {
		icon.balloon = windows.UTF16ToString(data.szInfo[:])
	}
	return true
}

func (f *fakeExplorer) setBusy(busy bool) {
	f.mu.Lock()
	f.busy = busy
	f.mu.Unlock()
}

// restart drops every icon, as a new Explorer process starts without them.
func (f *fakeExplorer) restart() {
	f.mu.Lock()
	f.icons = map[uint32]*fakeIcon{}
	f.mu.Unlock()
}

// icon returns a copy of the tray icon Explorer shows, or nil.
func (f *fakeExplorer) icon() *fakeIcon {
	f.mu.Lock()
	defer f.mu.Unlock()
	if icon := f.icons[trayIconID]; icon != nil {
		copied := *icon
		return &copied
	}
	return nil
}

func startTestTray(t *testing.T) (*Loop, *TrayIcon) {
	t.Helper()
	loop, err := StartLoop("Net Switch test tray refresh")
	if err != nil {
		t.Fatalf("StartLoop: %v", err)
	}
	t.Cleanup(loop.Close)
	tray, err := NewTrayIcon(loop, TrayCallbacks{})
	if err != nil {
		t.Fatalf("NewTrayIcon: %v", err)
	}
	t.Cleanup(tray.Close)
	return loop, tray
}

// trayViewAt is a view whose tooltip names the cable's download speed, so
// each speed gives a different tooltip.
func trayViewAt(kilobytesPerSecond float64) desktop.TrayView {
	return desktop.TrayView{
		Status:  "Net Switch: routing is on",
		Routing: true,
		Lines: []desktop.LineView{{
			Label: "Cable", Working: true, Measured: true, Down: kilobytesPerSecond * 1024,
		}},
	}
}

func updateTray(t *testing.T, tray *TrayIcon, kilobytesPerSecond float64) {
	t.Helper()
	if err := tray.Update(trayViewAt(kilobytesPerSecond)); err != nil {
		t.Fatalf("tray.Update: %v", err)
	}
}

func wantTooltip(t *testing.T, explorer *fakeExplorer, kilobytesPerSecond float64, when string) {
	t.Helper()
	icon := explorer.icon()
	if icon == nil {
		t.Fatalf("%s: Explorer has no Net Switch icon", when)
	}
	if want := desktop.Tooltip(trayViewAt(kilobytesPerSecond)); icon.tip != want {
		t.Fatalf("%s: tooltip is %q, want %q", when, icon.tip, want)
	}
}

func sendTaskbarCreated(t *testing.T, loop *Loop) {
	t.Helper()
	if loop.taskbarCreated == 0 {
		t.Fatal("TaskbarCreated was not registered")
	}
	if err := loop.Do(func() error {
		_, _ = loop.handleMessage(loop.trayHwnd, loop.taskbarCreated, 0, 0)
		return nil
	}); err != nil {
		t.Fatalf("loop.Do: %v", err)
	}
}

// On 2026-12-10 the owner's icon and tooltip stopped changing for good. One
// update had failed while the taskbar was busy; 1.0.0 then treated the icon
// as gone and only tried to add it, which Explorer refused because it still
// had the icon.
func TestTrayIconKeepsUpdatingAfterTheTaskbarWasBusy(t *testing.T) {
	explorer := installFakeExplorer(t)
	_, tray := startTestTray(t)

	updateTray(t, tray, 1)
	wantTooltip(t, explorer, 1, "before the taskbar was busy")

	explorer.setBusy(true)
	updateTray(t, tray, 2)
	explorer.setBusy(false)

	updateTray(t, tray, 3)
	wantTooltip(t, explorer, 3, "first update after the taskbar answered again")
	updateTray(t, tray, 4)
	wantTooltip(t, explorer, 4, "second update after the taskbar answered again")
}

// Explorer also broadcasts TaskbarCreated while it keeps the icon. Adding then
// fails, and the icon must still go on updating.
func TestTrayIconKeepsUpdatingAfterTaskbarCreatedWithTheIconKept(t *testing.T) {
	explorer := installFakeExplorer(t)
	loop, tray := startTestTray(t)
	updateTray(t, tray, 1)

	sendTaskbarCreated(t, loop)
	updateTray(t, tray, 2)
	wantTooltip(t, explorer, 2, "after TaskbarCreated")
	if icon := explorer.icon(); icon.version != notifyIconVersion4 {
		t.Fatalf("icon version is %d after TaskbarCreated, want %d", icon.version, notifyIconVersion4)
	}
}

// A restarted Explorer has no icon: the next update adds it back, with the
// version Shell_NotifyIcon requires after every add, with or without the
// TaskbarCreated broadcast.
func TestTrayIconReturnsAfterExplorerRestarts(t *testing.T) {
	explorer := installFakeExplorer(t)
	loop, tray := startTestTray(t)
	updateTray(t, tray, 1)

	explorer.restart()
	updateTray(t, tray, 2)
	wantTooltip(t, explorer, 2, "update after Explorer restarted")
	if icon := explorer.icon(); icon.version != notifyIconVersion4 {
		t.Fatalf("icon version is %d after it was added back, want %d", icon.version, notifyIconVersion4)
	}

	explorer.restart()
	sendTaskbarCreated(t, loop)
	wantTooltip(t, explorer, 2, "TaskbarCreated after Explorer restarted")
	if icon := explorer.icon(); icon.version != notifyIconVersion4 {
		t.Fatalf("icon version is %d after TaskbarCreated, want %d", icon.version, notifyIconVersion4)
	}
}

// Explorer reports a click on a notification through the icon's own message.
func TestClickingANotificationOpensTheWindow(t *testing.T) {
	installFakeExplorer(t)
	loop, err := StartLoop("Net Switch test notification click")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(loop.Close)
	opened := make(chan string, 2)
	tray, err := NewTrayIcon(loop, TrayCallbacks{
		OnOpenWindow:   func(app string) { opened <- app },
		OnToggleFlyout: func(int32, int32) { t.Error("the click opened the small panel") },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tray.Close)
	text := "Proton VPN is off. Net Switch is blocking your apps so nothing leaks. Open Net Switch to use Cable."
	if err := tray.Balloon("Apps blocked", text, true); err != nil {
		t.Fatal(err)
	}
	if err := loop.Do(func() error {
		loop.onTrayMsg(0, uintptr(trayIconID)<<16|ninBalloonClick)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(opened) != 1 || <-opened != "" {
		t.Fatal("a click on the notification didn't open the window")
	}
}

// When TaskbarCreated arrives while the taskbar is too busy to answer, this
// process can't tell whether Explorer kept the icon. Line pop-ups and the
// icon's removal at quit must still reach the icon Explorer kept.
func TestTrayBalloonAndCloseReachAnIconThatSeemedMissing(t *testing.T) {
	explorer := installFakeExplorer(t)
	loop, tray := startTestTray(t)
	updateTray(t, tray, 1)

	explorer.setBusy(true)
	sendTaskbarCreated(t, loop)
	explorer.setBusy(false)

	if err := tray.Balloon("Wi-Fi stick is down", "Its apps use the Cable until it's back.", true); err != nil {
		t.Fatalf("Balloon: %v", err)
	}
	if icon := explorer.icon(); icon == nil || icon.balloon != "Its apps use the Cable until it's back." {
		t.Fatalf("the line pop-up didn't reach the icon: %+v", icon)
	}

	tray.Close()
	if icon := explorer.icon(); icon != nil {
		t.Fatalf("Explorer still shows the icon after Close: %+v", icon)
	}
}
