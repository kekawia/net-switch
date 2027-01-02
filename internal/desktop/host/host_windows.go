//go:build windows

package host

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/kekawia/net-switch/internal/desktop"
	"github.com/kekawia/net-switch/internal/desktop/winui"
)

type windowsDesktopUI struct {
	cb desktop.UICallbacks

	mu           sync.Mutex
	baseURL      string
	token        string
	owner        string
	reachable    bool
	quitting     bool
	updating     bool // when Net Switch last answered
	offer        *[2]string
	settings     desktop.TraySettings
	settingsPath string
	notifier     desktop.EventNotifier
	closed       bool
	pairBusy     bool
	// The panel's last view, shown again when an app's icon arrives, and the
	// theme it had, kept while Net Switch doesn't answer.
	view  desktop.FlyoutView
	theme string
	icons *appIcons

	loop   *winui.Loop
	tray   *winui.TrayIcon
	speed  *winui.TaskbarSpeed
	flyout *winui.FlyoutWindow
	wv     *winui.WebView2Window
}

// New starts the Windows desktop tray, flyout, and WebView2 host shell.
func New(cb desktop.UICallbacks) desktop.UI {
	settingsPath, _ := desktop.DefaultTraySettingsPath()
	cfg := desktop.TraySettings{LineNotifications: true}
	if settingsPath != "" {
		cfg = desktop.LoadTraySettings(settingsPath)
	}
	loop, err := winui.StartLoop("Net Switch")
	if err != nil {
		fmt.Fprintln(os.Stderr, "desktop UI loop unavailable:", err)
		return desktop.NoopUI{}
	}

	u := &windowsDesktopUI{
		cb:           cb,
		settings:     cfg,
		settingsPath: settingsPath,
		loop:         loop,
	}
	u.icons = newAppIcons(cb.FetchIcon, u.showIcons)

	flyout, err := winui.NewFlyoutWindow(loop, u.handleFlyoutAction)
	if err == nil {
		u.flyout = flyout
	}
	tray, err := winui.NewTrayIcon(loop, winui.TrayCallbacks{
		Theme: u.chosenTheme,
		UpdateOffer: func() *[2]string {
			u.mu.Lock()
			defer u.mu.Unlock()
			return u.offer
		},
		Unreachable: func() bool {
			u.mu.Lock()
			defer u.mu.Unlock()
			return !u.reachable
		},
		Quitting: func() bool {
			u.mu.Lock()
			defer u.mu.Unlock()
			return u.quitting
		},
		OnToggleFlyout: func(anchorX, anchorY int32) {
			if u.flyout != nil {
				u.flyout.ToggleAt(anchorX, anchorY)
			} else {
				u.ShowWindow("")
			}
		},
		FlyoutDismissInfo: func() (time.Time, int32, int32) {
			if u.flyout != nil {
				return u.flyout.DismissInfo()
			}
			return time.Time{}, 0, 0
		},
		OnOpenWindow: func(appKey string) {
			u.ShowWindow(appKey)
		},
		OnOpenSettings: func() { u.showWindow("", true) },
		OnApplyUpdate: func(version string) {
			u.ShowWindow("")
			if u.cb.ApplyUpdate != nil {
				u.cb.ApplyUpdate(version)
			}
		},
		OnRemoveIcon: u.removeIcon,
		OnQuit: func() {
			if u.cb.Quit != nil {
				u.cb.Quit()
			}
		},
	})
	if err == nil {
		u.tray = tray
		if speed, err := winui.NewTaskbarSpeed(tray.ClickAt, tray.MenuAt); err == nil {
			u.speed = speed
			speed.Show(cfg.SpeedBar)
		}
	}

	userDataDir := ""
	if cacheDir, cacheErr := os.UserCacheDir(); cacheErr == nil && cacheDir != "" {
		userDataDir = filepath.Join(cacheDir, "Net Switch", "WebView2")
	}
	u.wv = winui.NewWebView2Window(loop, winui.WebView2Callbacks{
		URL: func() string {
			u.mu.Lock()
			defer u.mu.Unlock()
			return u.baseURL
		},
		Token: func() string {
			u.mu.Lock()
			defer u.mu.Unlock()
			return u.token
		},
		Theme:          u.chosenTheme,
		OnRefreshToken: cb.RefreshToken,
		OnQuit:         cb.Quit,
		Choices:        u.choices,
		OnChoice:       u.choose,
		OnFallback: func(string) {
			go u.openPairFallback()
		},
		UserDataDir: userDataDir,
	})
	return u
}

// removeIcon takes the speeds away together with the icon: without it, a click on
// them would do nothing.
func (u *windowsDesktopUI) removeIcon() {
	u.mu.Lock()
	tray, speed := u.tray, u.speed
	u.tray, u.speed = nil, nil
	u.mu.Unlock()
	go speed.Close()
	if tray != nil {
		tray.Close()
	}
}

// chosenTheme is the theme the window, the panel and the card have.
func (u *windowsDesktopUI) chosenTheme() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.theme
}

// choices are the switches that the window's Settings have for this program.
func (u *windowsDesktopUI) choices() map[string]bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return map[string]bool{"speedBar": u.settings.SpeedBar, "lineNotifications": u.settings.LineNotifications}
}

func (u *windowsDesktopUI) choose(name string, on bool) {
	u.changeSettings(func(s *desktop.TraySettings) {
		switch name {
		case "speedBar":
			s.SpeedBar = on
		case "lineNotifications":
			s.LineNotifications = on
		}
	})
}

// changeSettings changes a choice, saves it and follows it on the taskbar.
func (u *windowsDesktopUI) changeSettings(change func(*desktop.TraySettings)) {
	u.mu.Lock()
	change(&u.settings)
	s, path, speed := u.settings, u.settingsPath, u.speed
	u.mu.Unlock()
	if path != "" {
		_ = s.Save(path)
	}
	speed.Show(s.SpeedBar)
}

func (u *windowsDesktopUI) handleFlyoutAction(act winui.FlyoutAction) {
	switch {
	case act.Key == "open" || act.Key == "open-window" || act.Key == "more":
		u.ShowWindow("")
	case strings.HasPrefix(act.Key, "change:"):
		u.ShowWindow(strings.TrimPrefix(act.Key, "change:"))
	case act.Key == "quit":
		if u.cb.Quit != nil {
			u.cb.Quit()
		}
	case act.Endpoint == "/api/routing" && u.cb.ToggleRouting != nil:
		on, _ := act.Body["on"].(bool)
		u.cb.ToggleRouting(on)
	case act.Endpoint == "/api/combine" && u.cb.ToggleCombine != nil:
		on, _ := act.Body["on"].(bool)
		u.cb.ToggleCombine(on)
	case act.Endpoint == "/api/app-line" && u.cb.SetAppLine != nil:
		target, _ := act.Body["path"].(string)
		var linePtr *string
		if s, ok := act.Body["line"].(string); ok && s != "" {
			linePtr = &s
		}
		if target != "" {
			u.cb.SetAppLine(target, linePtr)
		}
	}
}

func (u *windowsDesktopUI) SetSession(baseURL, token, owner string) {
	u.mu.Lock()
	u.baseURL = baseURL
	u.token = token
	u.owner = owner
	wv := u.wv
	u.mu.Unlock()
	if wv != nil {
		wv.NotifyEndpointUpdated()
	}
}

func (u *windowsDesktopUI) ShowWindow(appKey string) { u.showWindow(appKey, false) }

func (u *windowsDesktopUI) showWindow(appKey string, settings bool) {
	u.mu.Lock()
	wv := u.wv
	closed := u.closed
	u.mu.Unlock()
	if closed {
		return
	}
	if wv == nil {
		go u.openPairFallback()
		return
	}
	open := func() error { return wv.Open(appKey) }
	if settings {
		open = wv.OpenSettings
	}
	if err := open(); err != nil {
		go u.openPairFallback()
	}
}

func (u *windowsDesktopUI) WindowVisible() bool {
	u.mu.Lock()
	wv := u.wv
	u.mu.Unlock()
	return wv != nil && wv.Visible()
}

func (u *windowsDesktopUI) openPairFallback() {
	if u.cb.OpenPair == nil {
		return
	}
	u.mu.Lock()
	if u.closed || u.pairBusy {
		u.mu.Unlock()
		return
	}
	u.pairBusy = true
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.pairBusy = false
		u.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pairURL, code, _, err := u.cb.OpenPair(ctx)
	if err != nil || pairURL == "" {
		return
	}
	if err := winui.OpenPairBrowserApp(pairURL); err != nil {
		return
	}
	if code != "" {
		u.Notify("Connect to Net Switch", "Enter this code in Net Switch: "+code+" (expires in two minutes).", false)
	}
}

func (u *windowsDesktopUI) UpdateState(raw map[string]any, reachable bool) {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.reachable = reachable
	quitting := u.quitting
	tray := u.tray
	speed := u.speed
	flyout := u.flyout
	var trayView desktop.TrayView
	var flyoutView desktop.FlyoutView
	if quitting {
		trayView = desktop.QuittingTray()
		flyoutView = desktop.UnavailableFlyout("Net Switch is quitting\u2026")
	} else if !reachable || raw == nil {
		u.offer = nil
		trayView = desktop.UnreachableTray(false)
		if u.updating {
			trayView = desktop.UpdatingTray()
		}
		flyoutView = desktop.UnavailableFlyout("Net Switch isn\u2019t responding.")
	} else {
		u.offer = desktop.UpdateOffer(raw)
		u.updating = desktop.UpdateRunning(raw)
		trayView = desktop.TrayFromState(raw)
		flyoutView = desktop.FlyoutFromState(raw)
		u.theme = flyoutView.Theme
		u.icons.attach(flyoutView.Apps)
		events, hasEvents := desktop.EventsFromState(raw)
		u.notifier.Read(events, hasEvents, u.settings.LineNotifications)
		if notice := u.notifier.Next(time.Now()); notice != nil && tray != nil {
			defer func(title, text string, warn bool) {
				_ = tray.Balloon(title, text, warn)
			}(notice.Title, notice.Text, notice.Warning)
		}
	}
	flyoutView.Theme = u.theme
	u.view = flyoutView
	if flyout != nil {
		flyout.SetView(flyoutView)
	}
	u.mu.Unlock()

	if tray != nil {
		_ = tray.Update(trayView)
	}
	speed.Update(trayView)
}

// showIcons puts the app icons that just arrived in the panel.
func (u *windowsDesktopUI) showIcons() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed || u.flyout == nil {
		return
	}
	u.view.Apps = slices.Clone(u.view.Apps)
	u.icons.attach(u.view.Apps)
	u.flyout.SetView(u.view)
}

func (u *windowsDesktopUI) SetActionFeedback(pendingKey, errMsg string) {
	u.mu.Lock()
	flyout := u.flyout
	quitting := u.quitting
	closed := u.closed
	u.mu.Unlock()
	if closed || flyout == nil {
		return
	}
	flyout.SetFeedback(pendingKey, errMsg, quitting)
}

func (u *windowsDesktopUI) SetQuitting() {
	u.mu.Lock()
	u.quitting = true
	tray := u.tray
	speed := u.speed
	flyout := u.flyout
	u.mu.Unlock()
	if tray != nil {
		_ = tray.Update(desktop.QuittingTray())
	}
	speed.Update(desktop.QuittingTray())
	if flyout != nil {
		flyout.SetFeedback("", "", true)
	}
}

func (u *windowsDesktopUI) Notify(title, body string, warning bool) {
	u.mu.Lock()
	tray := u.tray
	closed := u.closed
	u.mu.Unlock()
	if closed {
		return
	}
	if tray != nil {
		_ = tray.Balloon(title, body, warning)
		return
	}
	if u.cb.FallbackStatus != nil {
		_ = u.cb.FallbackStatus(body)
	}
}

func (u *windowsDesktopUI) Close() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	wv := u.wv
	flyout := u.flyout
	tray := u.tray
	speed := u.speed
	loop := u.loop
	u.wv = nil
	u.flyout = nil
	u.tray = nil
	u.speed = nil
	u.loop = nil
	u.mu.Unlock()

	speed.Close()
	if wv != nil {
		wv.Close()
	}
	if flyout != nil {
		flyout.Close()
	}
	if tray != nil {
		tray.Close()
	}
	if loop != nil {
		loop.Close()
	}
}

func openShellURI(uri string) {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return
	}
	addr, err := windows.UTF16PtrFromString(uri)
	if err != nil {
		return
	}
	_ = windows.ShellExecute(0, verb, addr, nil, nil, windows.SW_SHOWNORMAL)
}
