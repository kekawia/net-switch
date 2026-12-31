//go:build windows

package winui

import (
	"fmt"
	"image"
	"math"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/kekawia/net-switch/internal/desktop"
)

const (
	trayIconID         = 0x4E53
	notifyIconVersion4 = 4

	nimAdd        = 0x00000000
	nimModify     = 0x00000001
	nimDelete     = 0x00000002
	nimSetVersion = 0x00000004

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010
	nifShowTip = 0x00000080

	niifInfo    = 0x00000001
	niifWarning = 0x00000002

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	mfChecked   = 0x00000008
	mfUnchecked = 0x00000000
	mfGrayed    = 0x00000001
	mfDisabled  = 0x00000002

	tpmRightButton = 0x0002
	tpmLeftAlign   = 0x0000
	tpmRightAlign  = 0x0008
	tpmBottomAlign = 0x0020

	cmdTrayOpen        = 1
	cmdTrayQuit        = 2
	cmdTrayRemove      = 3
	cmdTrayUpdate      = 4
	cmdTrayLineNotices = 5
	cmdTrayNumbers     = 6
)

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

// TrayCallbacks handles user interactions from the system tray icon and menu.
type TrayCallbacks struct {
	NotificationsEnabled func() bool
	SpeedNumbers         func() bool   // asked whenever the icon is drawn, so a new choice shows at once
	Theme                func() string // of the card over the icon, as in desktop.FlyoutView
	UpdateOffer          func() *[2]string
	Unreachable          func() bool
	Quitting             func() bool
	OnToggleFlyout       func(anchorX, anchorY int32)
	FlyoutDismissInfo    func() (time.Time, int32, int32)
	OnOpenWindow         func(appKey string)
	OnToggleNotices      func()
	OnToggleNumbers      func()
	OnApplyUpdate        func(version string)
	OnRemoveIcon         func()
	OnQuit               func()
}

// TrayIcon owns the Win32 Shell_NotifyIconW notification-area icon, menu, and
// balloon notifications on a Loop's UI thread.
type TrayIcon struct {
	loop      *Loop
	cb        TrayCallbacks
	view      desktop.TrayView
	hIcon     uintptr
	lastSig   string
	lastSize  int
	added     bool
	closed    bool
	lastOffer *[2]string
	// version4 is true while Explorer handles the icon as NOTIFYICON_VERSION_4,
	// which adds NIN_SELECT and NIN_KEYSELECT to the plain mouse messages.
	version4 bool
	// placed is set once Explorer first showed the icon and keepPlacement ran.
	placed bool
	card   hoverCard
}

// NewTrayIcon registers the notification icon on loop's UI thread.
func NewTrayIcon(loop *Loop, cb TrayCallbacks) (*TrayIcon, error) {
	if loop == nil {
		return nil, fmt.Errorf("winui tray requires an active Loop")
	}
	t := &TrayIcon{
		loop: loop,
		cb:   cb,
		view: desktop.WaitingTray(),
	}
	t.card.tray = t
	err := loop.Do(func() error {
		loop.onTrayMsg = t.handleTrayMsg
		loop.onTaskbar = t.handleTaskbarCreated
		loop.onCommand = t.handleCommand
		return t.installOrRefresh(true)
	})
	if err != nil {
		return nil, err
	}
	return t, nil
}

// Update refreshes the tray icon bitmap and tooltip for view.
func (t *TrayIcon) Update(view desktop.TrayView) error {
	if t == nil || t.loop == nil {
		return nil
	}
	return t.loop.Do(func() error {
		if t.closed {
			return nil
		}
		t.view = view
		t.card.refresh()
		return t.installOrRefresh(false)
	})
}

// Balloon shows a Windows notification balloon tied to the tray icon.
func (t *TrayIcon) Balloon(title, body string, warning bool) error {
	if t == nil || t.loop == nil {
		return nil
	}
	return t.loop.Do(func() error {
		// Not gated on t.added: that is only this process's guess, and
		// Explorer may hold the icon anyway. Without the icon the call fails
		// and nothing is shown.
		if t.closed || t.loop.trayHwnd == 0 {
			return nil
		}
		var nid notifyIconDataW
		nid.cbSize = uint32(unsafe.Sizeof(nid))
		nid.hWnd = t.loop.trayHwnd
		nid.uID = trayIconID
		nid.uFlags = nifInfo | t.showTip()
		if warning {
			nid.dwInfoFlags = niifWarning
		} else {
			nid.dwInfoFlags = niifInfo
		}
		copyUTF16Z(nid.szInfoTitle[:], title)
		copyUTF16Z(nid.szInfo[:], body)
		shellNotify(nimModify, &nid)
		return nil
	})
}

// Close removes the tray icon and releases its GDI HICON handle.
func (t *TrayIcon) Close() {
	if t == nil || t.loop == nil {
		return
	}
	_ = t.loop.Do(func() error {
		if t.closed {
			return nil
		}
		t.closed = true
		t.card.close()
		t.loop.onTrayMsg = nil
		t.loop.onTaskbar = nil
		t.loop.onCommand = nil
		// Delete even when the last add seemed to fail: Explorer may have
		// applied it late, and a leftover icon would stay until hovered.
		if t.loop.trayHwnd != 0 {
			var nid notifyIconDataW
			nid.cbSize = uint32(unsafe.Sizeof(nid))
			nid.hWnd = t.loop.trayHwnd
			nid.uID = trayIconID
			shellNotify(nimDelete, &nid)
			t.added = false
		}
		DestroyHIcon(t.hIcon)
		t.hIcon = 0
		return nil
	})
}

// handleTaskbarCreated answers Explorer's TaskbarCreated broadcast. A new
// taskbar starts without the icon, but Explorer sends the message at other
// times too, keeping the icon, so show adds first and falls back to modify.
func (t *TrayIcon) handleTaskbarCreated() {
	if t.closed {
		return
	}
	t.added = false
	t.card.leave()
	_ = t.installOrRefresh(true)
}

// showTip lets Windows show its own hover text, unless the card is there for it.
func (t *TrayIcon) showTip() uint32 {
	if t.card.replacesText() {
		return 0
	}
	return nifShowTip
}

func (t *TrayIcon) installOrRefresh(forceAdd bool) error {
	if t.closed || t.loop.trayHwnd == 0 {
		return nil
	}
	iconSize := trayIconSize()
	face := t.face()
	if t.hIcon == 0 || face.sig != t.lastSig || iconSize != t.lastSize {
		next, err := iconFromImage(face.paint(iconSize))
		if err != nil {
			return err
		}
		DestroyHIcon(t.hIcon)
		t.hIcon = next
		t.lastSig = face.sig
		t.lastSize = iconSize
	}

	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = t.loop.trayHwnd
	nid.uID = trayIconID
	nid.uFlags = nifMessage | nifIcon | nifTip | t.showTip()
	nid.uCallbackMessage = wmTrayCallback
	nid.hIcon = t.hIcon
	copyUTF16Z(nid.szTip[:], face.tip)
	t.show(&nid, forceAdd || !t.added)
	return nil
}

// trayFace is what the icon shows at one moment.
type trayFace struct {
	sig   string // changes only when the picture does
	tip   string
	paint func(size int) *image.NRGBA
}

func (t *TrayIcon) face() trayFace {
	view := t.view
	if t.cb.SpeedNumbers != nil && t.cb.SpeedNumbers() {
		numbers := desktop.NumbersFromView(view)
		ink, arrowInk := readTaskbarLook().ink(view.Routing)
		return trayFace{
			sig:   fmt.Sprintf("%s over %s in %v and %v", numbers.Up, numbers.Down, ink, arrowInk),
			tip:   desktop.NumbersTooltip(view),
			paint: func(size int) *image.NRGBA { return desktop.PaintIconNumbers(numbers, size, ink, arrowInk) },
		}
	}
	return trayFace{
		sig:   desktop.IconSignature(view),
		tip:   desktop.Tooltip(view),
		paint: func(size int) *image.NRGBA { return desktop.PaintIconNRGBA(view, size) },
	}
}

// shellNotify sends one Shell_NotifyIconW message and reports whether
// Explorer accepted it. Tests replace it with a fake Explorer.
var shellNotify = func(message uint32, data *notifyIconDataW) bool {
	ok, _, _ := procShellNotifyIconW.Call(uintptr(message), uintptr(unsafe.Pointer(data)))
	return ok != 0
}

// show puts nid in the notification area, adding the icon or changing the one
// Explorer already has. Shell_NotifyIcon gives up after a few seconds while
// the taskbar is busy, and Explorer may still apply the call afterwards, so a
// failure doesn't tell whether the icon exists. When the expected operation
// fails, show tries the other one, and when both fail it keeps t.added as it
// was, so the next update (a second later) tries again. 1.0.0 took one failed
// modify to mean the icon was gone and from then on only tried to add it.
// Explorer still had it and refused every add, so the icon and its tooltip
// froze until Net Switch restarted.
func (t *TrayIcon) show(nid *notifyIconDataW, addFirst bool) {
	order := [2]uint32{nimModify, nimAdd}
	if addFirst {
		order = [2]uint32{nimAdd, nimModify}
	}
	for i, message := range order {
		if !shellNotify(message, nid) {
			continue
		}
		t.added = true
		// NIM_SETVERSION must follow every NIM_ADD. A modify that works after
		// a failed add can mean Explorer applied that add late, without the
		// version, so it follows that too.
		if message == nimAdd || i > 0 {
			t.setVersion4()
		}
		// Explorer has an entry for this program now: keep the taskbar
		// placement chosen for the previous version (tray_placement_windows.go).
		if !t.placed {
			t.placed = true
			keepPlacement()
		}
		return
	}
}

// setVersion4 asks Explorer for NOTIFYICON_VERSION_4 after every NIM_ADD, as
// Shell_NotifyIcon requires, and records whether it took.
func (t *TrayIcon) setVersion4() {
	var ver notifyIconDataW
	ver.cbSize = uint32(unsafe.Sizeof(ver))
	ver.hWnd = t.loop.trayHwnd
	ver.uID = trayIconID
	ver.uVersion = notifyIconVersion4
	t.version4 = shellNotify(nimSetVersion, &ver)
}

func (t *TrayIcon) handleTrayMsg(wParam, lParam uintptr) {
	if t.closed {
		return
	}
	ev := uint32(lParam & 0xFFFF)
	switch ev {
	case wmMouseMove:
		t.card.moved()
		return
	case ninPopupClose:
		t.card.look()
		return
	case wmLButtonDown, wmRButtonDown, ninSelect, ninKeySelect, wmContextMenu:
		t.card.click()
	}
	anchor := winPoint{
		X: int32(int16(wParam & 0xFFFF)),
		Y: int32(int16((wParam >> 16) & 0xFFFF)),
	}
	if anchor.X == 0 && anchor.Y == 0 {
		_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&anchor)))
	}
	switch ev {
	case wmLButtonUp, ninSelect, ninKeySelect:
		// With version 4, one left click arrives as WM_LBUTTONUP and then
		// NIN_SELECT (recorded on Windows 11, 2026-11-28). Answering both
		// opened the flyout and closed it again 4 ms later, so version 4
		// answers only the select notifications, as Windows Terminal does.
		// Without version 4, Explorer sends only the mouse messages.
		if ev == wmLButtonUp && t.version4 {
			return
		}
		if t.recentlyDismissedAt(anchor) {
			return
		}
		if t.cb.OnToggleFlyout != nil {
			t.cb.OnToggleFlyout(anchor.X, anchor.Y)
		} else if t.cb.OnOpenWindow != nil {
			t.cb.OnOpenWindow("")
		}
	case ninBalloonClick:
		if t.cb.OnOpenWindow != nil {
			t.cb.OnOpenWindow("")
		}
	case wmContextMenu, 0x0205 /* WM_RBUTTONUP */ :
		t.showContextMenu(anchor)
	}
}

func (t *TrayIcon) recentlyDismissedAt(pt winPoint) bool {
	if t.cb.FlyoutDismissInfo == nil {
		return false
	}
	dismissedAt, dx, dy := t.cb.FlyoutDismissInfo()
	if dismissedAt.IsZero() {
		return false
	}
	ms := 500
	if dct, _, _ := procGetDoubleClickTime.Call(); dct > 500 && dct < 5000 {
		ms = int(dct)
	}
	if time.Since(dismissedAt) > time.Duration(ms)*time.Millisecond {
		return false
	}
	scale := scaleAtPoint(pt)
	tol := int32(math.Round(6 * scale))
	if abs32(pt.X-dx) <= tol && abs32(pt.Y-dy) <= tol {
		return true
	}
	return false
}

func (t *TrayIcon) showContextMenu(anchor winPoint) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer func() { _, _, _ = procDestroyMenu.Call(menu) }()

	appendMenu := func(flags uintptr, id uintptr, label string) {
		u := utf16.Encode([]rune(strings.ReplaceAll(label, "\x00", "")))
		u = append(u, 0)
		_, _, _ = procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(&u[0])))
		runtime.KeepAlive(u)
	}
	appendMenu(mfString, cmdTrayOpen, "Open Net Switch")
	_, _, _ = procSetMenuDefaultItem.Call(menu, cmdTrayOpen, 0)

	t.lastOffer = nil
	if t.cb.UpdateOffer != nil {
		if offer := t.cb.UpdateOffer(); offer != nil {
			t.lastOffer = offer
			appendMenu(mfString, cmdTrayUpdate, "Update to Net Switch "+offer[0])
		}
	}
	_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)

	appendChoice := func(on bool, id uintptr, label string) {
		check := uintptr(mfUnchecked)
		if on {
			check = mfChecked
		}
		appendMenu(mfString|check, id, label)
	}
	appendChoice(t.cb.NotificationsEnabled == nil || t.cb.NotificationsEnabled(), cmdTrayLineNotices, "Show line notifications")
	appendChoice(t.cb.SpeedNumbers != nil && t.cb.SpeedNumbers(), cmdTrayNumbers, "Show speed as numbers")
	_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)

	quitting := t.cb.Quitting != nil && t.cb.Quitting()
	unreachable := t.cb.Unreachable != nil && t.cb.Unreachable()
	switch {
	case quitting:
		appendMenu(mfString|mfGrayed|mfDisabled, 0, "Quitting\u2026")
	case unreachable:
		appendMenu(mfString, cmdTrayRemove, "Remove this icon")
	default:
		appendMenu(mfString, cmdTrayQuit, "Quit Net Switch")
	}

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	if pt.X == 0 && pt.Y == 0 {
		pt = anchor
	}
	flags := uintptr(tpmRightButton | tpmBottomAlign | tpmLeftAlign)
	if align, _, _ := procGetSystemMetrics.Call(smMenuDropAlign); align != 0 {
		flags = uintptr(tpmRightButton | tpmBottomAlign | tpmRightAlign)
	}
	_, _, _ = procSetForegroundWindow.Call(t.loop.trayHwnd)
	_, _, _ = procTrackPopupMenuEx.Call(menu, flags, uintptr(pt.X), uintptr(pt.Y), t.loop.trayHwnd, 0)
	_, _, _ = procPostMessageW.Call(t.loop.trayHwnd, 0, 0, 0)
}

func (t *TrayIcon) handleCommand(id uint16) {
	switch id {
	case cmdTrayOpen:
		if t.cb.OnOpenWindow != nil {
			t.cb.OnOpenWindow("")
		}
	case cmdTrayUpdate:
		if t.lastOffer != nil && t.cb.OnApplyUpdate != nil {
			t.cb.OnApplyUpdate(t.lastOffer[0])
		}
	case cmdTrayLineNotices:
		if t.cb.OnToggleNotices != nil {
			t.cb.OnToggleNotices()
		}
	case cmdTrayNumbers:
		if t.cb.OnToggleNumbers != nil {
			t.cb.OnToggleNumbers()
			_ = t.installOrRefresh(false)
		}
	case cmdTrayRemove:
		if t.cb.OnRemoveIcon != nil {
			t.cb.OnRemoveIcon()
		}
	case cmdTrayQuit:
		if t.cb.OnQuit != nil {
			t.cb.OnQuit()
		}
	}
}

func trayIconSize() int {
	var n int
	if dpi := taskbarDPI(); dpi != 0 {
		n = int(metricForDPI(smCxSmIcon, dpi))
	} else {
		cx, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
		n = int(cx)
	}
	if n < 16 {
		return 16
	}
	if n > 64 {
		return 64
	}
	return n
}

func copyUTF16Z(dst []uint16, s string) {
	for i := range dst {
		dst[i] = 0
	}
	if len(dst) <= 1 || s == "" {
		return
	}
	encoded := utf16.Encode([]rune(s))
	limit := len(dst) - 1
	if len(encoded) > limit {
		encoded = encoded[:limit]
	}
	copy(dst, encoded)
}

func abs32(v int32) int32 {
	if v < 0 {
		return -v
	}
	return v
}
