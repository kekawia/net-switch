//go:build windows

package winui

import (
	"math"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/kekawia/net-switch/internal/desktop"
)

const (
	ninPopupClose  = 0x0407
	wmRButtonDown  = 0x0204
	wsExNoActivate = 0x08000000
	gaRoot         = 2

	// Windows' own hover text takes as long to open.
	cardWait = 400 * time.Millisecond
	// How often the card looks whether the mouse is still on the icon. Windows
	// says when the mouse moves away, but not when the icon does: Esc closes the
	// box of hidden icons under a mouse at rest.
	cardLookMs = 100
	// Windows keeps its hover text open, empty and unseen, for about a second
	// after the mouse has left. Turned on again before that, it would flash up.
	windowsTextRest = 2 * time.Second
	cardTimer       = 1
)

var (
	procShellNotifyIconGetRect   = shell32.NewProc("Shell_NotifyIconGetRect")
	procWindowFromPoint          = user32.NewProc("WindowFromPoint")
	procGetAncestor              = user32.NewProc("GetAncestor")
	procGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	procSetTimer                 = user32.NewProc("SetTimer")
	procKillTimer                = user32.NewProc("KillTimer")
	procUpdateWindow             = user32.NewProc("UpdateWindow")
)

// hoverCard is our own card over the tray icon while the mouse rests on it, in
// place of Windows' plain hover text.
//
// That text stays on until the mouse comes: Windows 11 opens it for whoever
// reaches the icon with the keyboard, and empty for an icon that has turned it
// off. An icon with the text on isn't told when the mouse comes (NIN_POPUPOPEN),
// so the card goes by the mouse moves. (Watched on build 26300, 2026-12-31.)
type hoverCard struct {
	tray    *TrayIcon
	hwnd    uintptr
	fonts   scaledFonts
	place   iconPlace
	scale   float64
	dark    bool
	edgeDWM bool

	over    bool      // the mouse is on the icon
	since   time.Time // when it came, or left
	clicked bool      // no card until the mouse comes again
	visible bool
}

// iconPlace is where the tray icon is, and the taskbar's window around it: the
// taskbar, or the box of hidden icons over it.
type iconPlace struct {
	icon, holder winRect
}

// moved answers a mouse move on the icon.
func (c *hoverCard) moved() {
	if c.over || !c.tray.version4 || !windowsTakesCards() || readTaskbarLook().contrast {
		return
	}
	place, on := iconUnderMouse(c.tray.loop.trayHwnd)
	if !on || c.hwnd == 0 && !c.create() {
		return
	}
	c.place, c.over, c.since, c.clicked = place, true, time.Now(), false
	_, _, _ = procSetTimer.Call(c.hwnd, cardTimer, cardLookMs, 0)
	_ = c.tray.installOrRefresh(false) // turns Windows' text off
}

// look closes the card once the mouse is off the icon, and opens it once the
// mouse has rested there. It goes on after the mouse has left, until Windows'
// own text can be on again.
func (c *hoverCard) look() {
	if !c.over {
		if !c.replacesText() {
			_, _, _ = procKillTimer.Call(c.hwnd, cardTimer)
			_ = c.tray.installOrRefresh(false)
		}
		return
	}
	place, on := iconUnderMouse(c.tray.loop.trayHwnd)
	if !on {
		c.leave()
		return
	}
	c.place = place
	if c.visible || c.clicked || time.Since(c.since) < cardWait {
		return
	}
	if open, _, _ := procIsWindowVisible.Call(c.tray.loop.flyoutHwnd); open != 0 {
		c.clicked = true // the panel says it all
		return
	}
	c.visible = true
	c.refresh()
}

// click makes room for what a click on the icon opens.
func (c *hoverCard) click() {
	c.clicked = true
	c.hide()
}

func (c *hoverCard) leave() {
	if c.over {
		c.over, c.since = false, time.Now()
		c.hide()
	}
}

func (c *hoverCard) hide() {
	if c.visible {
		c.visible = false
		_, _, _ = procShowWindow.Call(c.hwnd, swHide)
	}
}

// replacesText reports whether Windows' own hover text has to stay off.
func (c *hoverCard) replacesText() bool {
	return c.over || time.Since(c.since) < windowsTextRest
}

func (c *hoverCard) create() bool {
	class, err := windows.UTF16PtrFromString("NetSwitchCardWindow")
	if err != nil {
		return false
	}
	c.hwnd, _, _ = procCreateWindowExW.Call(
		wsExTopmost|wsExToolWindow|wsExNoActivate,
		uintptr(unsafe.Pointer(class)), 0,
		wsPopup,
		0, 0, 0, 0,
		0, 0, c.tray.loop.hInstance, 0,
	)
	runtime.KeepAlive(class)
	if c.hwnd == 0 {
		return false
	}
	c.tray.loop.registerHwnd(c.hwnd)
	c.tray.loop.setChildProc(c.hwnd, c.handleMessage)
	c.setDark(systemUsesDarkApps())
	return true
}

func (c *hoverCard) close() {
	c.leave()
	c.fonts.dispose()
	if c.hwnd != 0 {
		c.tray.loop.setChildProc(c.hwnd, nil)
		c.tray.loop.unregisterHwnd(c.hwnd)
		_, _, _ = procDestroyWindow.Call(c.hwnd)
		c.hwnd = 0
	}
}

func (c *hoverCard) setDark(dark bool) {
	c.dark = dark
	c.edgeDWM = flyoutDwmStyle(c.hwnd, dark, flyoutThemeFor(dark).frame)
}

func (c *hoverCard) renderer() *cardRenderer {
	return &cardRenderer{
		painter: newPainter(c.dark, c.scale, c.fonts.at(c.scale)),
		card:    desktop.CardFromView(c.tray.view),
	}
}

// refresh sizes, places and repaints the card while it is open.
func (c *hoverCard) refresh() {
	if !c.visible {
		return
	}
	theme := ""
	if c.tray.cb.Theme != nil {
		theme = c.tray.cb.Theme()
	}
	if dark := themeIsDark(theme); dark != c.dark {
		c.setDark(dark)
	}
	middle := winPoint{X: (c.place.icon.Left + c.place.icon.Right) / 2, Y: (c.place.icon.Top + c.place.icon.Bottom) / 2}
	screen := scaleAtPoint(middle)
	c.scale = screen * textScale()
	r := c.renderer()
	defer r.close()
	w, h, err := r.size(cardWidthDip, r.draw)
	if err != nil {
		return
	}
	x, y := cardPosition(c.place, workAreaAtPoint(middle), int32(w), int32(h), int32(math.Round(12*screen)))
	_, _, _ = procSetWindowPos.Call(c.hwnd, hwndTopMost, uintptr(x), uintptr(y), uintptr(w), uintptr(h), swpNoActivate|swpShowWindow)
	_, _, _ = procInvalidateRect.Call(c.hwnd, 0, 0)
	_, _, _ = procUpdateWindow.Call(c.hwnd)
}

func (c *hoverCard) handleMessage(hwnd uintptr, msg uint32, _, _ uintptr) (bool, uintptr) {
	switch msg {
	case wmTimer:
		c.look()
		return true, 0
	case wmEraseBkgnd:
		return true, 1
	case wmDpiChanged:
		return true, 0 // refresh sizes it for the screen it is on
	case wmPaint:
		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		if hdc != 0 {
			r := c.renderer()
			_ = r.paintTo(hdc, cardWidthDip, r.draw, !c.edgeDWM)
			r.close()
			_, _, _ = procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		}
		return true, 0
	}
	return false, 0
}

// cardPosition puts a card of w x h beside the taskbar's window that holds the
// icon, centered on the icon: above it, or where there is room.
func cardPosition(at iconPlace, work winRect, w, h, gap int32) (x, y int32) {
	x = (at.icon.Left + at.icon.Right - w) / 2
	y = (at.icon.Top + at.icon.Bottom - h) / 2
	switch {
	case at.holder.Top-gap-h >= work.Top:
		y = at.holder.Top - gap - h
	case at.holder.Bottom+gap+h <= work.Bottom:
		y = at.holder.Bottom + gap
	case at.holder.Right+gap+w <= work.Right:
		x = at.holder.Right + gap
	default:
		x = at.holder.Left - gap - w
	}
	x = max(min(x, work.Right-gap-w), work.Left+gap)
	y = max(min(y, work.Bottom-gap-h), work.Top+gap)
	return x, y
}

// iconUnderMouse finds the icon and reports whether the mouse is on it, with
// nothing in front. Tests replace it.
var iconUnderMouse = func(tray uintptr) (iconPlace, bool) {
	id := struct {
		cbSize   uint32
		hWnd     uintptr
		uID      uint32
		guidItem [16]byte
	}{hWnd: tray, uID: trayIconID}
	id.cbSize = uint32(unsafe.Sizeof(id))
	var at iconPlace
	var mouse winPoint
	if hr, _, _ := procShellNotifyIconGetRect.Call(uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&at.icon))); hr != 0 {
		return at, false
	}
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&mouse)))
	if mouse.X < at.icon.Left || mouse.X >= at.icon.Right || mouse.Y < at.icon.Top || mouse.Y >= at.icon.Bottom {
		return at, false
	}
	under, _, _ := procWindowFromPoint.Call(packPoint(mouse))
	holder, _, _ := procGetAncestor.Call(under, gaRoot)
	if holder == 0 || processOf(holder) != processOf(taskbarWindow()) {
		return at, false
	}
	_, _, _ = procGetWindowRect.Call(holder, uintptr(unsafe.Pointer(&at.holder)))
	return at, true
}

func processOf(hwnd uintptr) uint32 {
	var pid uint32
	_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	return pid
}

// windowsTakesCards reports whether Windows lets a program put a card in place
// of its hover text.
var windowsTakesCards = sync.OnceValue(func() bool {
	revision := uint64(0)
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		revision, _, _ = k.GetIntegerValue("UBR")
		_ = k.Close()
	}
	return buildTakesCards(windows.RtlGetVersion().BuildNumber, revision)
})

// The first Windows 11 shows its own text whatever a program asks for, until
// 22621.1343 (https://github.com/hardcodet/wpf-notifyicon/issues/65).
func buildTakesCards(build uint32, revision uint64) bool {
	return build < 22000 || build > 22621 || build == 22621 && revision >= 1343
}

// textScale is "Text size" in Windows' accessibility settings, which its own
// hover text follows too.
func textScale() float64 {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Accessibility`, registry.QUERY_VALUE)
	if err != nil {
		return 1
	}
	defer k.Close()
	percent, _, err := k.GetIntegerValue("TextScaleFactor")
	if err != nil {
		return 1 // never changed
	}
	return float64(min(max(percent, 100), 225)) / 100
}
