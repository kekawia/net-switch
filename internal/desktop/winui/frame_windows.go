//go:build windows

package winui

import (
	"encoding/json"
	"math"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The window draws its own title bar: the page's top bar is the caption.
// WebView2's non-client region support turns the page's `app-region: drag`
// area into a real title bar (drag, double-click to maximize, right-click for
// the window menu). Two small native child windows answer what a page can't,
// because WebView2's own child window takes every hit test over the page:
//
//   - the maximize button: Windows 11 offers its snap layouts menu only over
//     a window that answers WM_NCHITTEST with HTMAXBUTTON
//     (learn.microsoft.com/windows/apps/desktop/modernize/ui/apply-snap-layout-menu);
//   - a thin strip along the top edge that answers HTTOP while the window
//     isn't maximized, so it still resizes from the top.
//
// They have no picture of their own (WS_EX_NOREDIRECTIONBITMAP), so the page
// shows through, and WS_EX_LAYERED at full opacity keeps them from cutting
// their shape out of WebView2 below while they still take the mouse. Windows
// Terminal covers its title bar the same way (NonClientIslandWindow.cpp).
// Only not painting isn't enough: the strip showed white and the maximize
// icon was gone. The maximize button's own hover and press come to the page
// as messages, since the mouse there belongs to the native window.
// When WebView2 can't make a title bar (runtime older than 131), the window
// keeps Windows' own caption and tells the page so.

const (
	wmNcCalcSize      = 0x0083
	wmNcHitTest       = 0x0084
	wmNcMouseMove     = 0x00A0
	wmNcLButtonDown   = 0x00A1
	wmNcLButtonUp     = 0x00A2
	wmNcLButtonDblClk = 0x00A3
	wmNcRButtonDown   = 0x00A4
	wmNcRButtonUp     = 0x00A5
	wmNcMouseLeave    = 0x02A2

	htTop       = 12
	htTopLeft   = 13
	htTopRight  = 14
	htMaxButton = 9

	tmeNonClient     = 0x00000010
	wsChild          = 0x40000000
	wsClipSiblings   = 0x04000000
	swpNoZOrder      = 0x0004
	swpFrameChanged  = 0x0020
	swpNoOwnerZOrder = 0x0200
	swMaximize       = 3
	swMinimize       = 6
	smCxSizeFrame    = 32
	smCySizeFrame    = 33
	smCxPaddedBorder = 92
	stockNullBrush   = 5

	wsExLayered             = 0x00080000
	wsExNoRedirectionBitmap = 0x00200000
	lwaAlpha                = 0x00000002

	dwmaUseImmersiveDarkMode = 20
	dwmaCaptionColor         = 35

	frameSinkClass = "NetSwitchFrameSink"
)

// The window's background in each theme (the design's Window colour), shown
// while the page loads or catches up with a resize.
var (
	windowBgDark  = [3]byte{0x0F, 0x10, 0x13}
	windowBgLight = [3]byte{0xF5, 0xF6, 0xF8}
)

var (
	procIsZoomed                   = user32.NewProc("IsZoomed")
	procGetWindowRect              = user32.NewProc("GetWindowRect")
	procGetSystemMetricsForDpi     = user32.NewProc("GetSystemMetricsForDpi")
	procSetLayeredWindowAttributes = user32.NewProc("SetLayeredWindowAttributes")
	procGetStockObject             = gdi32.NewProc("GetStockObject")
	iidSettings9                   = mustGUID("{0528a73b-e92d-49f4-927a-e547dddaa37d}")
)

// frameState belongs to the window's UI thread.
type frameState struct {
	native    bool    // Windows draws the caption (WebView2 can't make a title bar)
	maxSink   uintptr // over the page's maximize button
	topSink   uintptr // along the top edge
	maxRect   winRect // the page's maximize button, in client pixels
	hover     bool
	pressed   bool
	maximized bool
	dark      bool
	bgBrush   uintptr
}

// windowMessage is what the page sends about the window itself.
type windowMessage struct {
	Type   string `json:"type"`
	Action string `json:"action"`
	Theme  string `json:"theme"`
	Rect   *struct {
		X      float64 `json:"x"`
		Y      float64 `json:"y"`
		Width  float64 `json:"width"`
		Height float64 `json:"height"`
	} `json:"rect"`
}

func isZoomed(hwnd uintptr) bool {
	r, _, _ := procIsZoomed.Call(hwnd)
	return r != 0
}

func windowDPI(hwnd uintptr) uintptr {
	if procGetDpiForWindow.Find() == nil {
		if dpi, _, _ := procGetDpiForWindow.Call(hwnd); dpi > 0 {
			return dpi
		}
	}
	return 96
}

func metricForDPI(index int, dpi uintptr) int32 {
	if procGetSystemMetricsForDpi.Find() == nil {
		v, _, _ := procGetSystemMetricsForDpi.Call(uintptr(index), dpi)
		return int32(v)
	}
	v, _, _ := procGetSystemMetrics.Call(uintptr(index))
	return int32(v)
}

// resizeBorder is the thickness of Windows' sizing border at the window's
// DPI: 8 pixels at 100% scaling.
func resizeBorder(hwnd uintptr) (x, y int32) {
	dpi := windowDPI(hwnd)
	pad := metricForDPI(smCxPaddedBorder, dpi)
	return metricForDPI(smCxSizeFrame, dpi) + pad, metricForDPI(smCySizeFrame, dpi) + pad
}

// systemUsesDarkApps reads Windows' "Choose your app mode" setting, the
// theme a new install starts in until the page says otherwise.
func systemUsesDarkApps() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return true
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AppsUseLightTheme")
	if err != nil {
		return true
	}
	return v == 0
}

// themeIsDark resolves the theme chosen in Settings: "dark", "light", or ""
// for Windows' own.
func themeIsDark(theme string) bool {
	if theme == "" {
		return systemUsesDarkApps()
	}
	return theme == "dark"
}

// prepareFrame runs once the window exists: it applies the starting theme,
// makes Windows recompute the frame without a caption and adds the two
// child windows.
func (w *WebView2Window) prepareFrame() {
	theme := ""
	if w.cb.Theme != nil {
		theme = w.cb.Theme()
	}
	w.setTheme(themeIsDark(theme))
	w.frame.maximized = isZoomed(w.hwnd)
	if w.frame.native {
		return
	}
	w.frame.maxSink = w.createFrameSink(w.maxSinkMessage)
	w.frame.topSink = w.createFrameSink(w.topSinkMessage)
	w.frameChanged()
	w.placeFrameSinks()
}

func (w *WebView2Window) frameChanged() {
	_, _, _ = procSetWindowPos.Call(w.hwnd, 0, 0, 0, 0, 0,
		swpFrameChanged|swpNoMove|swpNoSize|swpNoZOrder|swpNoOwnerZOrder|swpNoActivate)
}

// useNativeFrame gives the caption back to Windows when WebView2 can't turn
// the page's top bar into one.
func (w *WebView2Window) useNativeFrame() {
	if w.frame.native {
		return
	}
	w.frame.native = true
	for _, sink := range []uintptr{w.frame.maxSink, w.frame.topSink} {
		if sink != 0 {
			_, _, _ = procShowWindow.Call(sink, swHide)
		}
	}
	if w.hwnd != 0 {
		w.frameChanged()
	}
	w.postWindowState()
}

func (w *WebView2Window) createFrameSink(proc func(hwnd uintptr, msg uint32, wParam, lParam uintptr) (bool, uintptr)) uintptr {
	cname, err := windows.UTF16PtrFromString(frameSinkClass)
	if err != nil {
		return 0
	}
	hwnd, _, _ := procCreateWindowExW.Call(wsExLayered|wsExNoRedirectionBitmap, uintptr(unsafe.Pointer(cname)), 0,
		wsChild|wsClipSiblings, 0, 0, 0, 0, w.hwnd, 0, w.loop.hInstance, 0)
	if hwnd == 0 {
		return 0
	}
	// A layered window isn't there, for the mouse either, until it has this.
	_, _, _ = procSetLayeredWindowAttributes.Call(hwnd, 0, 255, lwaAlpha)
	w.loop.setChildProc(hwnd, proc)
	w.loop.registerHwnd(hwnd)
	return hwnd
}

func (w *WebView2Window) destroyFrameSinks() {
	for _, sink := range []*uintptr{&w.frame.maxSink, &w.frame.topSink} {
		if *sink != 0 {
			w.loop.setChildProc(*sink, nil)
			w.loop.unregisterHwnd(*sink)
			_, _, _ = procDestroyWindow.Call(*sink)
			*sink = 0
		}
	}
	if w.frame.bgBrush != 0 {
		_, _, _ = procDeleteObject.Call(w.frame.bgBrush)
		w.frame.bgBrush = 0
	}
}

// frameCalcSize keeps Windows' sizing borders on the left, right and bottom
// (invisible on Windows 11, so the window resizes there as usual) and turns
// the caption into page.
func (w *WebView2Window) frameCalcSize(hwnd, wParam, lParam uintptr) (bool, uintptr) {
	if w.frame.native || wParam == 0 || lParam == 0 {
		return false, 0
	}
	// NCCALCSIZE_PARAMS starts with the proposed window rectangle.
	rc := (*winRect)(ptrFromAddr(lParam))
	top := rc.Top
	res, _, _ := procDefWindowProcW.Call(hwnd, wmNcCalcSize, wParam, lParam)
	rc.Top = top
	if isZoomed(hwnd) {
		// A maximized window hangs its borders off the screen's edges; keep
		// the top bar on the screen.
		_, y := resizeBorder(hwnd)
		rc.Top += y
	}
	return true, res
}

// placeFrameSinks puts the child windows where the page's maximize button
// and the window's top edge are.
func (w *WebView2Window) placeFrameSinks() {
	if w.hwnd == 0 {
		return
	}
	show := func(sink uintptr, rc winRect, on bool) {
		if sink == 0 {
			return
		}
		if !on || rc.Right <= rc.Left || rc.Bottom <= rc.Top {
			_, _, _ = procShowWindow.Call(sink, swHide)
			return
		}
		// HWND_TOP keeps it above WebView2's own child window.
		_, _, _ = procSetWindowPos.Call(sink, 0, uintptr(rc.Left), uintptr(rc.Top),
			uintptr(rc.Right-rc.Left), uintptr(rc.Bottom-rc.Top), swpNoActivate|swpShowWindow)
	}
	custom := !w.frame.native
	show(w.frame.maxSink, w.frame.maxRect, custom)
	var client winRect
	_, _, _ = procGetClientRect.Call(w.hwnd, uintptr(unsafe.Pointer(&client)))
	_, edge := resizeBorder(w.hwnd)
	show(w.frame.topSink, winRect{Right: client.Right, Bottom: edge}, custom && !isZoomed(w.hwnd))
}

func (w *WebView2Window) maxSinkMessage(hwnd uintptr, msg uint32, _, _ uintptr) (bool, uintptr) {
	switch msg {
	case wmNcHitTest:
		return true, htMaxButton
	case wmNcMouseMove:
		if !w.frame.hover {
			w.frame.hover = true
			w.postWindowState()
		}
		tme := trackMouseEventStruct{dwFlags: tmeLeave | tmeNonClient, hwndTrack: hwnd}
		tme.cbSize = uint32(unsafe.Sizeof(tme))
		_, _, _ = procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
		return true, 0
	case wmNcMouseLeave:
		if w.frame.hover || w.frame.pressed {
			w.frame.hover, w.frame.pressed = false, false
			w.postWindowState()
		}
		return true, 0
	case wmNcLButtonDown, wmNcLButtonDblClk:
		// Never DefWindowProc: it would start its own caption-button tracking.
		w.frame.pressed = true
		w.postWindowState()
		return true, 0
	case wmNcLButtonUp:
		if w.frame.pressed {
			w.frame.pressed = false
			w.toggleMaximize()
			w.postWindowState()
		}
		return true, 0
	case wmNcRButtonDown, wmNcRButtonUp:
		return true, 0
	}
	return false, 0
}

func (w *WebView2Window) topSinkMessage(hwnd uintptr, msg uint32, wParam, lParam uintptr) (bool, uintptr) {
	switch msg {
	case wmNcHitTest:
		var rc winRect
		_, _, _ = procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
		x := int32(int16(lParam & 0xFFFF))
		bx, _ := resizeBorder(w.hwnd)
		switch {
		case x < rc.Left+2*bx:
			return true, htTopLeft
		case x >= rc.Right-2*bx:
			return true, htTopRight
		}
		return true, htTop
	case wmNcLButtonDown, wmNcLButtonDblClk:
		// The window resizes itself (or, on a double click, stretches to the
		// screen's height), as from its own top border.
		_, _, _ = procPostMessageW.Call(w.hwnd, uintptr(msg), wParam, lParam)
		return true, 0
	}
	return false, 0
}

func (w *WebView2Window) toggleMaximize() {
	if isZoomed(w.hwnd) {
		_, _, _ = procShowWindow.Call(w.hwnd, swRestore)
	} else {
		_, _, _ = procShowWindow.Call(w.hwnd, swMaximize)
	}
}

// onFrameResized follows a resize or maximize: the top strip only exists
// while the window isn't maximized, and the page shows restore or maximize.
func (w *WebView2Window) onFrameResized() {
	w.placeFrameSinks()
	if z := isZoomed(w.hwnd); z != w.frame.maximized {
		w.frame.maximized = z
		w.postWindowState()
	}
}

// handleWindowMessage acts on the page's window buttons and reports.
func (w *WebView2Window) handleWindowMessage(raw string) {
	var inner string
	if json.Unmarshal([]byte(raw), &inner) == nil && inner != "" {
		raw = inner
	}
	var m windowMessage
	if json.Unmarshal([]byte(raw), &m) != nil {
		return
	}
	switch m.Type {
	case "netswitch-theme":
		switch m.Theme {
		case "dark":
			w.setTheme(true)
		case "light":
			w.setTheme(false)
		}
		return
	case "netswitch-window":
	default:
		return
	}
	switch m.Action {
	case "ready":
		w.postWindowState()
	case "minimize":
		_, _, _ = procShowWindow.Call(w.hwnd, swMinimize)
	case "toggle-maximize":
		w.toggleMaximize()
	case "close":
		_, _, _ = procPostMessageW.Call(w.hwnd, wmClose, 0, 0)
	case "max-button":
		if m.Rect == nil {
			return
		}
		r := m.Rect
		// Each edge rounds on its own so the rectangle stays on the pixels
		// the page drew.
		w.frame.maxRect = winRect{
			Left:   int32(math.Round(r.X)),
			Top:    int32(math.Round(r.Y)),
			Right:  int32(math.Round(r.X + r.Width)),
			Bottom: int32(math.Round(r.Y + r.Height)),
		}
		w.placeFrameSinks()
	}
}

func (w *WebView2Window) postWindowState() {
	if w.webview == 0 {
		return
	}
	frame := "custom"
	if w.frame.native {
		frame = "native"
	}
	b, _ := json.Marshal(map[string]any{
		"type":       "netswitch-window",
		"frame":      frame,
		"maximized":  w.frame.maximized,
		"maxHover":   w.frame.hover,
		"maxPressed": w.frame.pressed,
	})
	w.postJSONMessage(string(b))
}

// setTheme matches what Windows draws around and behind the page to the
// page's theme: the window's border and menu colours, the background shown
// while the page loads or catches up with a resize.
func (w *WebView2Window) setTheme(dark bool) {
	w.frame.dark = dark
	bg := windowBgLight
	if dark {
		bg = windowBgDark
	}
	colorRef := uintptr(bg[0]) | uintptr(bg[1])<<8 | uintptr(bg[2])<<16
	if w.frame.bgBrush != 0 {
		_, _, _ = procDeleteObject.Call(w.frame.bgBrush)
	}
	w.frame.bgBrush, _, _ = procCreateSolidBrush.Call(colorRef)
	if w.hwnd != 0 && dwmapi.Load() == nil {
		on := int32(0)
		if dark {
			on = 1
		}
		caption := int32(colorRef)
		_, _, _ = procDwmSetWindowAttribute.Call(w.hwnd, dwmaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&on)), 4)
		_, _, _ = procDwmSetWindowAttribute.Call(w.hwnd, dwmaCaptionColor, uintptr(unsafe.Pointer(&caption)), 4)
		_, _, _ = procInvalidateRect.Call(w.hwnd, 0, 1)
	}
	w.setControllerBackground()
}

// setControllerBackground paints WebView2's empty surface in the theme's
// colour, so neither a white nor a black flash shows before the page.
func (w *WebView2Window) setControllerBackground() {
	if w.ctrl == 0 {
		return
	}
	ctrl2 := comQueryInterface(w.ctrl, iidController2)
	if ctrl2 == 0 {
		return
	}
	bg := windowBgLight
	if w.frame.dark {
		bg = windowBgDark
	}
	// COREWEBVIEW2_COLOR {A, R, G, B} passed by value.
	color := uintptr(255) | uintptr(bg[0])<<8 | uintptr(bg[1])<<16 | uintptr(bg[2])<<24
	comCall1(ctrl2, 27, color) // put_DefaultBackgroundColor
	comRelease(ctrl2)
}

// eraseBackground fills the window in the theme's colour where the page
// hasn't drawn yet.
func (w *WebView2Window) eraseBackground(hwnd, hdc uintptr) (bool, uintptr) {
	if w.frame.bgBrush == 0 || hdc == 0 {
		return false, 0
	}
	var rc winRect
	_, _, _ = procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	_, _, _ = procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), w.frame.bgBrush)
	return true, 1
}
