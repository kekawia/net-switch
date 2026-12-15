//go:build windows

package winui

import (
	"fmt"
	"image/color"
	"math"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kekawia/net-switch/internal/desktop"
)

const (
	ttmActivate        = 0x0401
	ttmSetTipBkColor   = 0x0413
	ttmSetTipTextColor = 0x0414
	ttmSetMaxTipWidth  = 0x0418
	ttmSetMargin       = 0x041A
	ttmAddToolW        = 0x0432
	ttmUpdateTipTextW  = 0x0439
	ttfIDIsHwnd        = 0x0001
	ttfSubclass        = 0x0010
	ttsAlwaysTip       = 0x01
	ttsNoPrefix        = 0x02
	wmSetFont          = 0x0030
	gwlStyle           = ^uintptr(15) // GWL_STYLE, -16
	wsBorder           = 0x00800000
	swpNoSize          = 0x0001
	swpNoMove          = 0x0002
	srccopy            = 0x00CC0020
)

var (
	procCreateFontIndirectW = gdi32.NewProc("CreateFontIndirectW")
	procGetWindowLongPtrW   = user32.NewProc("GetWindowLongPtrW")
	procSetWindowLongPtrW   = user32.NewProc("SetWindowLongPtrW")
)

// How long the panel shows a choice Net Switch accepted but doesn't report yet.
const flyoutChoiceWait = 3 * time.Second

// toolInfoW is TTTOOLINFOW without its last field, lpReserved. Only version 6
// of the common controls takes the longer one, and a program without a
// manifest for it gets version 5, which refuses the tool and never shows a tip.
type toolInfoW struct {
	cbSize   uint32
	uFlags   uint32
	hwnd     uintptr
	uId      uintptr
	rect     winRect
	hinst    uintptr
	lpszText *uint16
	lParam   uintptr
}

type flyoutRectF struct {
	x, y, w, h float32
}

func (r flyoutRectF) contains(x, y float32) bool {
	return x >= r.x && x < r.x+r.w && y >= r.y && y < r.y+r.h
}

// FlyoutAction identifies an interactive element in the flyout.
type FlyoutAction struct {
	Key      string
	Endpoint string
	Body     map[string]any
}

type flyoutHit struct {
	bounds flyoutRectF
	action FlyoutAction
	tip    string
}

type flyoutNote struct {
	bounds flyoutRectF
	tip    string
}

// FlyoutWindow owns the Win32 DWM popup flyout for Net Switch.
type FlyoutWindow struct {
	loop     *Loop
	hwnd     uintptr
	tipHwnd  uintptr
	tipFont  uintptr
	onAction func(FlyoutAction)
	view     desktop.FlyoutView
	scale    float64
	dark     bool
	edgeDWM  bool
	workArea winRect
	hits     []flyoutHit
	notes    []flyoutNote
	look     flyoutLook
	pending  string
	// The choice just clicked. The panel shows it at once, until Net Switch
	// reports it, refuses it, or flyoutChoiceWait has passed since chosenAt.
	chosen    *FlyoutAction
	chosenAt  time.Time
	tip       string
	visible   bool
	tracking  bool
	dismissAt time.Time
	dismissX  int32
	dismissY  int32
	closed    bool
	// The panel's GDI+ fonts, made once per scale. Every show measured and
	// then drew the panel with a fresh set of each.
	fontCache flyoutFonts
	fontScale float64
}

func (f *FlyoutWindow) cachedFonts(hdc uintptr) flyoutFonts {
	if f.fontCache.title.handle == 0 || f.fontScale != f.scale {
		f.fontCache.dispose()
		dc := hdc
		if dc == 0 {
			dc, _, _ = procGetDC.Call(0)
			if dc != 0 {
				defer procReleaseDC.Call(0, dc)
			}
		}
		f.fontCache = loadFlyoutFonts(dc, f.scale)
		f.fontScale = f.scale
	}
	return f.fontCache
}

// NewFlyoutWindow creates the hidden borderless flyout popup on loop's UI thread.
func NewFlyoutWindow(loop *Loop, onAction func(FlyoutAction)) (*FlyoutWindow, error) {
	if loop == nil {
		return nil, fmt.Errorf("flyout requires an active Loop")
	}
	connecting := desktop.UnavailableFlyout("Connecting to Net Switch…")
	connecting.Alert = false
	f := &FlyoutWindow{
		loop:     loop,
		onAction: onAction,
		view:     connecting,
		scale:    1.0,
	}
	err := loop.Do(func() error {
		loop.flyoutProc = f.handleMessage
		cname, err := windows.UTF16PtrFromString("NetSwitchFlyoutWindow")
		if err != nil {
			return err
		}
		tname, err := windows.UTF16PtrFromString("Net Switch flyout")
		if err != nil {
			return err
		}
		hwnd, _, callErr := procCreateWindowExW.Call(
			wsExTopmost|wsExToolWindow,
			uintptr(unsafe.Pointer(cname)),
			uintptr(unsafe.Pointer(tname)),
			wsPopup,
			0, 0, flyoutWidthDip, 320,
			0, 0, loop.hInstance, 0,
		)
		runtime.KeepAlive(cname)
		runtime.KeepAlive(tname)
		if hwnd == 0 {
			return fmt.Errorf("CreateWindowExW flyout: %w", callErr)
		}
		f.hwnd = hwnd
		loop.flyoutHwnd = hwnd
		loop.registerHwnd(hwnd)
		f.setDark(systemUsesDarkApps())
		f.createTooltip()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (f *FlyoutWindow) followTheme() {
	if dark := themeIsDark(f.view.Theme); dark != f.dark {
		f.setDark(dark)
	}
}

func (f *FlyoutWindow) setDark(dark bool) {
	f.dark = dark
	f.edgeDWM = flyoutDwmStyle(f.hwnd, dark, flyoutThemeFor(dark).frame)
	f.dressTooltip()
}

// setScale follows the screen the panel is on.
func (f *FlyoutWindow) setScale(scale float64) {
	if scale != f.scale {
		f.scale = scale
		f.dressTooltip()
	}
}

func colorRef(c color.NRGBA) uintptr {
	return uintptr(c.R) | uintptr(c.G)<<8 | uintptr(c.B)<<16
}

func (f *FlyoutWindow) createTooltip() {
	tc, _ := windows.UTF16PtrFromString("tooltips_class32")
	tt, _, _ := procCreateWindowExW.Call(
		wsExTopmost,
		uintptr(unsafe.Pointer(tc)),
		0,
		wsPopup|ttsAlwaysTip|ttsNoPrefix,
		0, 0, 0, 0,
		f.hwnd, 0, f.loop.hInstance, 0,
	)
	runtime.KeepAlive(tc)
	if tt == 0 {
		return
	}
	f.tipHwnd = tt
	f.dressTooltip()
	empty := []uint16{0}
	ti := f.toolInfo(&empty[0])
	_, _, _ = procSendMessageW.Call(tt, ttmAddToolW, 0, uintptr(unsafe.Pointer(&ti)))
	runtime.KeepAlive(empty)
}

// dressTooltip gives the hover texts the look the window's have, at the
// panel's scale.
func (f *FlyoutWindow) dressTooltip() {
	if f.tipHwnd == 0 {
		return
	}
	theme := flyoutThemeFor(f.dark)
	px := func(dip float64) int32 { return int32(math.Round(dip * f.scale)) }
	margin := winRect{Left: px(8), Top: px(4), Right: px(8), Bottom: px(4)}
	_, _, _ = procSendMessageW.Call(f.tipHwnd, ttmSetTipBkColor, colorRef(theme.raised), 0)
	_, _, _ = procSendMessageW.Call(f.tipHwnd, ttmSetTipTextColor, colorRef(theme.ink), 0)
	_, _, _ = procSendMessageW.Call(f.tipHwnd, ttmSetMargin, 0, uintptr(unsafe.Pointer(&margin)))
	_, _, _ = procSendMessageW.Call(f.tipHwnd, ttmSetMaxTipWidth, 0, uintptr(px(280)))

	lf := logfontW{lfHeight: -px(13), lfWeight: 400, lfQuality: 5} // CLEARTYPE_QUALITY
	copy(lf.lfFaceName[:len(lf.lfFaceName)-1], utf16.Encode([]rune("Segoe UI")))
	if font, _, _ := procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf))); font != 0 {
		_, _, _ = procSendMessageW.Call(f.tipHwnd, wmSetFont, font, 0)
		if f.tipFont != 0 {
			_, _, _ = procDeleteObject.Call(f.tipFont)
		}
		f.tipFont = font
	}

	if flyoutDwmStyle(f.tipHwnd, f.dark, theme.frame) {
		// Windows draws the edge; the control's own is a black line.
		style, _, _ := procGetWindowLongPtrW.Call(f.tipHwnd, gwlStyle)
		_, _, _ = procSetWindowLongPtrW.Call(f.tipHwnd, gwlStyle, style&^wsBorder)
	}
}

// toolInfo names the panel to its tooltip, with a text.
func (f *FlyoutWindow) toolInfo(text *uint16) toolInfoW {
	return toolInfoW{
		cbSize:   uint32(unsafe.Sizeof(toolInfoW{})),
		uFlags:   ttfIDIsHwnd | ttfSubclass,
		hwnd:     f.hwnd,
		uId:      f.hwnd,
		lpszText: text,
	}
}

func (f *FlyoutWindow) setTooltipText(text string) {
	if f.tipHwnd == 0 || f.tip == text {
		return
	}
	f.tip = text
	// The panel is one thing to the tooltip: switched off between two texts, it
	// shows the next one where the pointer is now.
	_, _, _ = procSendMessageW.Call(f.tipHwnd, ttmActivate, 0, 0)
	if text == "" {
		return
	}
	u := utf16.Encode([]rune(strings.ReplaceAll(text, "\x00", "")))
	u = append(u, 0)
	ti := f.toolInfo(&u[0])
	_, _, _ = procSendMessageW.Call(f.tipHwnd, ttmUpdateTipTextW, 0, uintptr(unsafe.Pointer(&ti)))
	runtime.KeepAlive(u)
	_, _, _ = procSendMessageW.Call(f.tipHwnd, ttmActivate, 1, 0)
}

// SetView updates the rendered FlyoutView and repaints if visible.
func (f *FlyoutWindow) SetView(next desktop.FlyoutView) {
	if f == nil || f.loop == nil {
		return
	}
	f.loop.Post(func() {
		if f.closed {
			return
		}
		f.view = next
		if f.chosen != nil && f.pending == "" {
			_, waiting := withChoice(next, *f.chosen)
			if !waiting || time.Since(f.chosenAt) > flyoutChoiceWait {
				f.chosen = nil
			}
		}
		f.refresh()
	})
}

// SetFeedback says which action is running, why the last one failed, and
// whether Net Switch is quitting.
func (f *FlyoutWindow) SetFeedback(action, message string, quitting bool) {
	if f == nil || f.loop == nil {
		return
	}
	f.loop.Post(func() {
		if f.closed {
			return
		}
		f.pending = action
		f.look.errMsg = message
		f.look.quitting = quitting
		f.chosenAt = time.Now()
		if message != "" {
			f.chosen = nil
		}
		f.refresh()
	})
}

// refresh sizes and repaints the panel while it is open.
func (f *FlyoutWindow) refresh() {
	if !f.visible {
		return
	}
	f.followTheme()
	f.place()
	_, _, _ = procInvalidateRect.Call(f.hwnd, 0, 0)
}

// ToggleAt toggles visibility near anchor (or hides if already visible).
func (f *FlyoutWindow) ToggleAt(anchorX, anchorY int32) {
	if f == nil || f.loop == nil {
		return
	}
	// A tray click already arrives on the UI thread: answer it there rather
	// than posting it back to the same thread's queue.
	_ = f.loop.Do(func() error {
		if f.closed || f.hwnd == 0 {
			return nil
		}
		if f.visible {
			f.hide()
			return nil
		}
		pt := winPoint{X: anchorX, Y: anchorY}
		if pt.X == 0 && pt.Y == 0 {
			_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
		}
		f.workArea = workAreaAtPoint(pt)
		f.setScale(scaleAtPoint(pt))
		f.look.hover, f.look.keyboard, f.look.pressed = "", "", ""
		f.followTheme()
		f.place()
		_, _, _ = procShowWindow.Call(f.hwnd, swShow)
		_, _, _ = procSetForegroundWindow.Call(f.hwnd)
		f.visible = true
		_, _, _ = procInvalidateRect.Call(f.hwnd, 0, 0)
		return nil
	})
}

// hide closes the panel. An error it showed isn't news the next time.
func (f *FlyoutWindow) hide() {
	f.visible = false
	f.look.errMsg = ""
	_, _, _ = procShowWindow.Call(f.hwnd, swHide)
}

// left closes the panel because another window is taking over. ShowWindow
// would bring some other window to the front in the middle of that, and the
// click that went to Net Switch's own window was lost.
func (f *FlyoutWindow) left() {
	f.visible = false
	f.look.errMsg = ""
	_, _, _ = procSetWindowPos.Call(f.hwnd, 0, 0, 0, 0, 0, swpNoSize|swpNoMove|swpNoZOrder|swpNoActivate|swpHideWindow)
}

// DismissInfo returns when and where the flyout was last deactivated so a
// tray click used to dismiss it does not immediately reopen it.
func (f *FlyoutWindow) DismissInfo() (time.Time, int32, int32) {
	if f == nil {
		return time.Time{}, 0, 0
	}
	var at time.Time
	var x, y int32
	_ = f.loop.Do(func() error {
		at, x, y = f.dismissAt, f.dismissX, f.dismissY
		return nil
	})
	return at, x, y
}

// Close destroys the flyout window and tooltip child.
func (f *FlyoutWindow) Close() {
	if f == nil || f.loop == nil {
		return
	}
	_ = f.loop.Do(func() error {
		if f.closed {
			return nil
		}
		f.closed = true
		if f.tipHwnd != 0 {
			_, _, _ = procDestroyWindow.Call(f.tipHwnd)
			f.tipHwnd = 0
		}
		if f.tipFont != 0 {
			_, _, _ = procDeleteObject.Call(f.tipFont)
			f.tipFont = 0
		}
		f.fontCache.dispose()
		if f.hwnd != 0 {
			f.loop.flyoutProc = nil
			f.loop.flyoutHwnd = 0
			f.loop.unregisterHwnd(f.hwnd)
			_, _, _ = procDestroyWindow.Call(f.hwnd)
			f.hwnd = 0
		}
		return nil
	})
}

func (f *FlyoutWindow) renderer(hdc uintptr) *flyoutRenderer {
	view := f.view
	if f.chosen != nil {
		view, _ = withChoice(view, *f.chosen)
	}
	return &flyoutRenderer{
		view:   view,
		look:   f.look,
		theme:  flyoutThemeFor(f.dark),
		scale:  f.scale,
		fonts:  f.cachedFonts(hdc),
		strFmt: map[int32]uintptr{},
	}
}

// withChoice returns the view as it looks once the choice is made, and
// whether that differs from the view.
func withChoice(view desktop.FlyoutView, choice FlyoutAction) (desktop.FlyoutView, bool) {
	on, _ := choice.Body["on"].(bool)
	switch choice.Endpoint {
	case "/api/routing":
		waiting := view.RoutingWanted != on
		view.RoutingWanted = on
		return view, waiting
	case "/api/combine":
		waiting := view.CombineOn != on
		view.CombineOn = on
		return view, waiting
	case "/api/app-line":
		for i, app := range view.Apps {
			for _, opt := range view.Options {
				if flyoutOptionKey(app, opt) != choice.Key || onOption(app, opt) {
					continue
				}
				app.Blocked, app.Choice = false, nil
				if opt.HasVal {
					app.Choice = &opt.Value
				}
				view.Apps = slices.Clone(view.Apps)
				view.Apps[i] = app
				return view, true
			}
		}
	}
	return view, false
}

func (f *FlyoutWindow) place() {
	if f.hwnd == 0 {
		return
	}
	r := f.renderer(0)
	defer r.close()
	w, h, err := r.size()
	if err != nil {
		return
	}
	margin := int32(math.Round(12 * f.scale))
	x := f.workArea.Right - int32(w) - margin
	y := f.workArea.Bottom - int32(h) - margin
	if x < f.workArea.Left+margin {
		x = f.workArea.Left + margin
	}
	if y < f.workArea.Top+margin {
		y = f.workArea.Top + margin
	}
	_, _, _ = procSetWindowPos.Call(f.hwnd, hwndTopMost, uintptr(x), uintptr(y), uintptr(w), uintptr(h), swpNoActivate)
}

func (f *FlyoutWindow) handleMessage(hwnd uintptr, msg uint32, wParam, lParam uintptr) (bool, uintptr) {
	switch msg {
	case wmEraseBkgnd:
		return true, 1
	case wmActivate:
		if uint16(wParam&0xFFFF) == 0 {
			f.dismissAt = time.Now()
			var pt winPoint
			_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
			f.dismissX, f.dismissY = pt.X, pt.Y
			f.left()
		}
		return true, 0
	case wmDpiChanged:
		dpi := float64(uint16(wParam & 0xFFFF))
		if dpi > 0 {
			f.setScale(dpi / 96.0)
		}
		mon, _, _ := procMonitorFromWindow.Call(hwnd, monitorDefault)
		if mon != 0 {
			var mi monitorInfo
			mi.cbSize = uint32(unsafe.Sizeof(mi))
			if ok, _, _ := procGetMonitorInfoW.Call(mon, uintptr(unsafe.Pointer(&mi))); ok != 0 {
				f.workArea = mi.rcWork
			}
		}
		f.place()
		_, _, _ = procInvalidateRect.Call(hwnd, 0, 0)
		return true, 0
	case wmPaint:
		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		if hdc != 0 {
			f.paint(hdc)
			_, _, _ = procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		}
		return true, 0
	case wmMouseMove:
		if !f.tracking {
			tme := trackMouseEventStruct{
				cbSize:    uint32(unsafe.Sizeof(trackMouseEventStruct{})),
				dwFlags:   tmeLeave,
				hwndTrack: hwnd,
			}
			_, _, _ = procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
			f.tracking = true
		}
		x, y := f.pointAt(lParam)
		nextHover, nextTip := "", ""
		if hit := f.hitAt(x, y); hit != nil {
			nextHover, nextTip = hit.action.Key, hit.tip
		} else {
			nextTip = f.noteAt(x, y)
		}
		f.setTooltipText(nextTip)
		if nextHover != f.look.hover {
			f.look.hover = nextHover
			_, _, _ = procInvalidateRect.Call(hwnd, 0, 0)
		}
		return true, 0
	case wmMouseLeave:
		f.tracking = false
		if f.look.hover != "" {
			f.look.hover = ""
			_, _, _ = procInvalidateRect.Call(hwnd, 0, 0)
		}
		return true, 0
	case wmLButtonDown:
		f.look.pressed, f.look.keyboard = "", ""
		if hit := f.hitAt(f.pointAt(lParam)); hit != nil {
			f.look.pressed = hit.action.Key
		}
		_, _, _ = procSetCapture.Call(hwnd)
		_, _, _ = procInvalidateRect.Call(hwnd, 0, 0)
		return true, 0
	case wmLButtonUp:
		_, _, _ = procReleaseCapture.Call()
		before := f.look.pressed
		f.look.pressed = ""
		if hit := f.hitAt(f.pointAt(lParam)); hit != nil && hit.action.Key == before {
			f.act(hit.action)
		}
		_, _, _ = procInvalidateRect.Call(hwnd, 0, 0)
		return true, 0
	case wmKeyDown, wmSysKeyDown:
		switch uint32(wParam) {
		case vkEscape:
			f.hide()
			return true, 0
		case vkTab:
			if len(f.hits) > 0 {
				step := 1
				if ks, _, _ := procGetKeyState.Call(vkShift); ks&0x8000 != 0 {
					step = -1
				}
				at := slices.IndexFunc(f.hits, func(h flyoutHit) bool { return h.action.Key == f.look.keyboard })
				if at < 0 && step < 0 {
					at = 0
				}
				f.look.keyboard = f.hits[(at+step+len(f.hits))%len(f.hits)].action.Key
				_, _, _ = procInvalidateRect.Call(hwnd, 0, 0)
			}
			return true, 0
		case vkReturn, vkSpace:
			for _, h := range f.hits {
				if h.action.Key == f.look.keyboard {
					f.act(h.action)
					_, _, _ = procInvalidateRect.Call(hwnd, 0, 0)
					break
				}
			}
			return true, 0
		}
	}
	return false, 0
}

// act runs what was clicked. One change at a time: while one is running the
// panel still looks and moves the same, but takes no other.
func (f *FlyoutWindow) act(action FlyoutAction) {
	if f.onAction == nil {
		return
	}
	if action.Endpoint != "" {
		if f.pending != "" {
			return
		}
		f.chosen, f.chosenAt = &action, time.Now()
	}
	f.onAction(action)
}

// pointAt reads a mouse message's position in the panel's own units.
func (f *FlyoutWindow) pointAt(lParam uintptr) (x, y float32) {
	return float32(int16(lParam&0xFFFF)) / float32(f.scale), float32(int16((lParam>>16)&0xFFFF)) / float32(f.scale)
}

func (f *FlyoutWindow) hitAt(x, y float32) *flyoutHit {
	for i := range f.hits {
		if f.hits[i].bounds.contains(x, y) {
			return &f.hits[i]
		}
	}
	return nil
}

func (f *FlyoutWindow) noteAt(x, y float32) string {
	for _, note := range f.notes {
		if note.bounds.contains(x, y) {
			return note.tip
		}
	}
	return ""
}

func (f *FlyoutWindow) paint(hdc uintptr) {
	r := f.renderer(hdc)
	defer r.close()
	hBmp, w, h, err := r.render(!f.edgeDWM)
	if err != nil {
		return
	}
	defer func() { _, _, _ = procDeleteObject.Call(hBmp) }()
	f.hits = r.hits
	f.notes = r.notes

	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	if memDC == 0 {
		return
	}
	defer func() { _, _, _ = procDeleteDC.Call(memDC) }()
	oldBmp, _, _ := procSelectObject.Call(memDC, hBmp)
	_, _, _ = procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, srccopy)
	_, _, _ = procSelectObject.Call(memDC, oldBmp)
}
