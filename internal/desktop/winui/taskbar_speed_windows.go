//go:build windows

package winui

import (
	"image/color"
	"math"
	"runtime"
	"slices"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kekawia/net-switch/internal/desktop"
)

const (
	speedLoopClass = "NetSwitchTaskbarSpeedLoop"

	speedTimer = 1
	// How often the readout looks whether the taskbar moved, changed its look
	// or was replaced. New speeds are drawn at once.
	speedLook = 500 * time.Millisecond
	// How often it asks where the taskbar's buttons are. It also asks when Start
	// or the tray moved, and for a moment after, while Windows slides the others.
	speedRoomLook = 5 * time.Second
	speedSettles  = 1500 * time.Millisecond

	speedRowDip      = 16 // the line height of the taskbar's clock
	speedPadDip      = 6
	speedGapDip      = 4
	speedArrowDip    = 8
	speedArrowGapDip = 11 // between an arrow and the longest speed
	speedButtonDip   = 44 // an app's button

	wmDestroyed        = 0x0002
	wmMouseActivate    = 0x0021
	wmRButtonUp        = 0x0205
	maNoActivate       = 3
	wsExNoParentNotify = 0x00000004
	wsExNoInheritRTL   = 0x00100000
	gaParent           = 1
	gwHwndPrev         = 3
	ulwAlpha           = 2
	blendSourceAlpha   = 0x01FF0000 // AC_SRC_OVER, opaque, AC_SRC_ALPHA
	antialiasedQuality = 4

	dtRight       = 0x0002
	dtVCenter     = 0x0004
	dtSingleLine  = 0x0020
	dtNoClip      = 0x0100
	dtNoPrefix    = 0x0800
	bkTransparent = 1
)

var (
	procFindWindowExW         = user32.NewProc("FindWindowExW")
	procGetWindow             = user32.NewProc("GetWindow")
	procMapWindowPoints       = user32.NewProc("MapWindowPoints")
	procUpdateLayeredWindow   = user32.NewProc("UpdateLayeredWindow")
	procDrawTextW             = user32.NewProc("DrawTextW")
	procSetTextColor          = gdi32.NewProc("SetTextColor")
	procSetBkMode             = gdi32.NewProc("SetBkMode")
	procGetTextFaceW          = gdi32.NewProc("GetTextFaceW")
	procGetTextExtentPoint32W = gdi32.NewProc("GetTextExtentPoint32W")
	procGdiFlush              = gdi32.NewProc("GdiFlush")
)

// taskbarPlace is the taskbar, its corner with the icons and the clock, and its
// Start button.
type taskbarPlace struct {
	hwnd             uintptr
	bar, tray, start winRect
}

// strip is the part of the taskbar's height that people see. With a touch screen
// the taskbar's window can be higher than what it draws, and Start isn't.
func (p taskbarPlace) strip() (top, bottom int32) {
	if p.bar.Right-p.bar.Left >= p.bar.Bottom-p.bar.Top && p.start.Bottom > p.start.Top {
		return p.start.Top, p.start.Bottom
	}
	return p.bar.Top, p.bar.Bottom
}

// speedLooks is all that the picture of the readout depends on.
type speedLooks struct {
	up, down string
	ink      speedInk
	scale    float64
	height   int32 // the most it can have
	hover    bool
}

// TaskbarSpeed shows the upload and the download on the taskbar, beside the
// tray. Its window is a child of the taskbar. A window of its own on top of the
// taskbar goes behind it as soon as someone clicks the taskbar; a child stays,
// and also hides and moves with the taskbar.
//
// Windows ties the input of a child's thread to that of the taskbar, so it has
// a thread that does nothing else: a busy window or panel can't hold up the
// taskbar.
type TaskbarSpeed struct {
	loop    *Loop
	find    func() (taskbarPlace, bool)
	watch   func(ask <-chan uintptr, answer func(buttons []winRect, err error))
	onClick func(x, y int32)
	onMenu  func(x, y int32)

	// Used on loop's thread only.
	on    bool
	view  desktop.TrayView
	hwnd  uintptr
	hover bool
	drawn speedLooks // what the window shows
	size  winPoint
	at    winPoint // where it is on the taskbar

	ask      chan uintptr // to watch, while on
	asked    time.Time
	answered bool
	buttons  []winRect
	place    taskbarPlace
	settled  time.Time // when the buttons have stopped moving
	away     bool      // at the other end of the taskbar, for lack of room
}

// NewTaskbarSpeed prepares the readout, which stays off until Show. onClick and
// onMenu get the mouse's position and must not wait for anything.
func NewTaskbarSpeed(onClick, onMenu func(x, y int32)) (*TaskbarSpeed, error) {
	loop, err := startLoop(speedLoopClass, "Net Switch taskbar speed")
	if err != nil {
		return nil, err
	}
	s := &TaskbarSpeed{loop: loop, find: findTaskbar, watch: watchTaskbarButtons, onClick: onClick, onMenu: onMenu, view: desktop.WaitingTray()}
	loop.Post(func() { loop.setChildProc(loop.trayHwnd, s.handleLoopMessage) })
	return s, nil
}

// Show turns the readout on or off.
func (s *TaskbarSpeed) Show(on bool) {
	if s == nil {
		return
	}
	s.loop.Post(func() {
		s.on = on
		if !on {
			_, _, _ = procKillTimer.Call(s.loop.trayHwnd, speedTimer)
			s.detach()
			s.stopAsking()
			return
		}
		if s.ask == nil {
			s.ask = make(chan uintptr, 1)
			go s.watch(s.ask, s.heard(s.ask))
		}
		_, _, _ = procSetTimer.Call(s.loop.trayHwnd, speedTimer, uintptr(speedLook.Milliseconds()), 0)
		s.refresh()
	})
}

// Update shows the speeds of view.
func (s *TaskbarSpeed) Update(view desktop.TrayView) {
	if s == nil {
		return
	}
	s.loop.Post(func() {
		s.view = view
		s.refresh()
	})
}

// Close takes the readout off the taskbar. It doesn't wait long for a taskbar
// that hangs; Windows removes the window when the program ends.
func (s *TaskbarSpeed) Close() {
	if s == nil {
		return
	}
	s.Show(false)
	closed := make(chan struct{})
	go func() {
		_ = s.loop.Do(func() error { return nil }) // Close drops what is queued
		s.loop.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
	}
}

// Done closes when the readout is gone for good.
func (s *TaskbarSpeed) Done() <-chan struct{} { return s.loop.Done() }

// handleLoopMessage answers the loop's own hidden window, which outlives the
// taskbar when Explorer restarts.
func (s *TaskbarSpeed) handleLoopMessage(_ uintptr, msg uint32, wParam, _ uintptr) (bool, uintptr) {
	switch {
	case msg == wmTimer && wParam == speedTimer:
		s.refresh()
		return true, 0
	case s.loop.taskbarCreated != 0 && msg == s.loop.taskbarCreated:
		s.refresh()
		return true, 0
	}
	return false, 0
}

func (s *TaskbarSpeed) handleMessage(hwnd uintptr, msg uint32, _, _ uintptr) (bool, uintptr) {
	switch msg {
	case wmMouseActivate:
		return true, maNoActivate
	case wmMouseMove:
		if !s.hover {
			track := trackMouseEventStruct{dwFlags: tmeLeave, hwndTrack: hwnd}
			track.cbSize = uint32(unsafe.Sizeof(track))
			_, _, _ = procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&track)))
			s.hover = true
			s.refresh()
		}
		return true, 0
	case wmMouseLeave:
		s.hover = false
		s.refresh()
		return true, 0
	case wmLButtonUp, wmRButtonUp:
		var mouse winPoint
		_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&mouse)))
		if msg == wmLButtonUp && s.onClick != nil {
			s.onClick(mouse.X, mouse.Y)
		} else if msg == wmRButtonUp && s.onMenu != nil {
			s.onMenu(mouse.X, mouse.Y)
		}
		return true, 0
	case wmDestroyed: // by detach, or by Windows together with the taskbar
		s.forget()
		return true, 0
	}
	return false, 0
}

func (s *TaskbarSpeed) detach() {
	if s.hwnd != 0 {
		_, _, _ = procDestroyWindow.Call(s.hwnd)
		s.forget()
	}
}

func (s *TaskbarSpeed) forget() {
	if s.hwnd != 0 {
		s.loop.setChildProc(s.hwnd, nil)
		s.loop.unregisterHwnd(s.hwnd)
	}
	s.hwnd, s.hover, s.drawn = 0, false, speedLooks{}
}

func (s *TaskbarSpeed) attach(bar uintptr) bool {
	if s.hwnd != 0 {
		// This fails for a window that went away with its taskbar, too.
		if parent, _, _ := procGetAncestor.Call(s.hwnd, gaParent); parent == bar {
			return true
		}
		s.detach()
	}
	class, err := windows.UTF16PtrFromString("NetSwitchTaskbarSpeed")
	if err != nil {
		return false
	}
	s.hwnd, _, _ = procCreateWindowExW.Call(
		wsExLayered|wsExNoActivate|wsExNoParentNotify|wsExNoInheritRTL,
		uintptr(unsafe.Pointer(class)), 0,
		wsChild,
		0, 0, 0, 0,
		bar, 0, s.loop.hInstance, 0,
	)
	runtime.KeepAlive(class)
	if s.hwnd == 0 {
		return false
	}
	s.loop.registerHwnd(s.hwnd)
	s.loop.setChildProc(s.hwnd, s.handleMessage)
	return true
}

func (s *TaskbarSpeed) stopAsking() {
	if s.ask != nil {
		close(s.ask)
	}
	s.ask, s.asked, s.answered, s.buttons, s.away = nil, time.Time{}, false, nil, false
}

// heard takes the answers to what was sent to ask. When Windows doesn't say
// where the buttons are, the readout goes beside the tray all the same.
func (s *TaskbarSpeed) heard(ask chan uintptr) func([]winRect, error) {
	return func(buttons []winRect, err error) {
		s.loop.Post(func() {
			if s.ask != ask {
				return
			}
			s.answered = true
			if err == nil {
				s.buttons = buttons
			}
			s.refresh()
		})
	}
}

// askForButtons asks when it is time to, without waiting for the answer.
func (s *TaskbarSpeed) askForButtons(place taskbarPlace) {
	now := time.Now()
	if place != s.place {
		s.place, s.settled = place, now.Add(speedSettles)
	}
	every := speedRoomLook
	if now.Before(s.settled) {
		every = speedLook
	}
	if now.Sub(s.asked) < every {
		return
	}
	select {
	case s.ask <- place.hwnd:
		s.asked = now
	default: // still busy with the last one
	}
}

// refresh puts the readout on the taskbar and draws it, where that changes
// anything. What fails is tried again half a second later.
func (s *TaskbarSpeed) refresh() {
	if !s.on {
		return
	}
	place, ok := s.find()
	if !ok || !s.attach(place.hwnd) {
		return
	}
	s.askForButtons(place)
	dpi := 1.0
	if v, _, _ := procGetDpiForWindow.Call(place.hwnd); v != 0 {
		dpi = float64(v) / 96
	}
	top, bottom := place.strip()
	looks := speedLooks{scale: dpi, height: bottom - top, hover: s.hover}
	looks.up, looks.down = desktop.SpeedsFromView(s.view)
	looks.ink = readTaskbarLook().ink(s.view.Routing)
	if looks != s.drawn {
		pic, err := drawSpeed(looks)
		if err != nil {
			return
		}
		size, from, blend := winPoint{X: pic.w, Y: pic.h}, winPoint{}, uint32(blendSourceAlpha)
		done, _, _ := procUpdateLayeredWindow.Call(s.hwnd, 0, 0, uintptr(unsafe.Pointer(&size)),
			pic.dc, uintptr(unsafe.Pointer(&from)), 0, uintptr(unsafe.Pointer(&blend)), ulwAlpha)
		pic.close()
		if done == 0 {
			return
		}
		s.drawn, s.size = looks, size
	}

	if !s.answered {
		return
	}
	spare := int32(0)
	if s.away { // back beside the tray once there is room for another app, too
		spare = int32(math.Round(speedButtonDip * dpi))
	}
	x, y, away, fits := speedPosition(place, s.buttons, s.size.X, s.size.Y, int32(math.Round(speedGapDip*dpi)), spare)
	s.away = away
	if !fits {
		_, _, _ = procShowWindow.Call(s.hwnd, swHide)
		return
	}
	// As a rectangle, because on a right-to-left taskbar x counts from the right.
	at := winRect{Left: x, Top: y, Right: x + s.size.X, Bottom: y + s.size.Y}
	_, _, _ = procMapWindowPoints.Call(0, place.hwnd, uintptr(unsafe.Pointer(&at)), 2)
	to := winPoint{X: min(at.Left, at.Right), Y: at.Top}
	above, _, _ := procGetWindow.Call(s.hwnd, gwHwndPrev)
	shown, _, _ := procIsWindowVisible.Call(s.hwnd)
	if to != s.at || above != 0 || shown == 0 {
		// 0 is HWND_TOP: in front of the taskbar's own children.
		_, _, _ = procSetWindowPos.Call(s.hwnd, 0, uintptr(to.X), uintptr(to.Y), 0, 0, swpNoSize|swpNoActivate|swpShowWindow)
		s.at = to
	}
}

func findTaskbar() (taskbarPlace, bool) {
	place := taskbarPlace{hwnd: taskbarWindow()}
	tray := taskbarChild(place.hwnd, "TrayNotifyWnd")
	if tray == 0 {
		return place, false
	}
	a, _, _ := procGetWindowRect.Call(place.hwnd, uintptr(unsafe.Pointer(&place.bar)))
	b, _, _ := procGetWindowRect.Call(tray, uintptr(unsafe.Pointer(&place.tray)))
	if start := taskbarChild(place.hwnd, "Start"); start != 0 {
		_, _, _ = procGetWindowRect.Call(start, uintptr(unsafe.Pointer(&place.start)))
	}
	// While Explorer starts, the tray has no size yet.
	return place, a != 0 && b != 0 && place.tray.Right > place.tray.Left && place.tray.Bottom > place.tray.Top
}

func taskbarChild(bar uintptr, class string) uintptr {
	name, err := windows.UTF16PtrFromString(class)
	if bar == 0 || err != nil {
		return 0
	}
	child, _, _ := procFindWindowExW.Call(bar, 0, uintptr(unsafe.Pointer(name)), 0)
	runtime.KeepAlive(name)
	return child
}

// speedPosition finds room on the taskbar for a readout of w x h: on the inner
// side of the tray, which is left of it, right of it in right-to-left languages,
// and above it on a vertical taskbar. The widgets can stand between the two.
// Where the app buttons leave no room there (and spare more), it goes away to
// the other end of a taskbar with centered buttons. It reports false when there
// is no room at all.
func speedPosition(place taskbarPlace, buttons []winRect, w, h, gap, spare int32) (x, y int32, away, fits bool) {
	type span struct{ from, to int32 }
	bar := place.bar
	vertical := bar.Bottom-bar.Top > bar.Right-bar.Left
	mirrored := !vertical && place.tray.Left+place.tray.Right < bar.Left+bar.Right
	// along is where r is on the taskbar's length, with the tray at its end.
	along := func(r winRect) span {
		if vertical {
			return span{r.Top, r.Bottom}
		}
		if mirrored {
			return span{bar.Left + bar.Right - r.Right, bar.Left + bar.Right - r.Left}
		}
		return span{r.Left, r.Right}
	}
	whole, tray, start := along(bar), along(place.tray), along(place.start)
	top, bottom := place.strip()
	length, x, y := w, int32(0), (top+bottom-h)/2
	if vertical {
		length, x = h, (bar.Left+bar.Right-w)/2
	}
	if x < bar.Left && vertical || y < bar.Top && !vertical {
		return 0, 0, false, false
	}

	var inner []span // from the tray inward
	before := whole.from
	for _, b := range buttons {
		s := along(b)
		if s.from < tray.from {
			inner = append(inner, s)
		}
		if s.to <= start.from {
			before = max(before, s.to)
		}
	}
	slices.SortFunc(inner, func(a, b span) int { return int(b.to - a.to) })
	at, edge := int32(0), tray.from
	for i := 0; i < 2 && !fits; i++ {
		free := whole.from
		if i < len(inner) {
			free = inner[i].to
		}
		at = edge - gap - length
		fits = at >= free+gap+spare
		if i >= len(inner) || inner[i].from <= start.from {
			break
		}
		edge = inner[i].from
	}
	if !fits && place.start != (winRect{}) {
		at = before + gap
		fits = at+length+gap <= start.from
		away = fits
	}
	switch {
	case vertical:
		y = at
	case mirrored:
		x = bar.Left + bar.Right - at - length
	default:
		x = at
	}
	return x, y, away, fits
}

// speedPicture is a bitmap in a device context, as UpdateLayeredWindow takes it.
type speedPicture struct {
	dc, bitmap, old uintptr
	w, h            int32
	bgra            []byte // premultiplied
}

func newSpeedPicture(w, h int32) (*speedPicture, error) {
	dc, _, err := procCreateCompatibleDC.Call(0)
	if dc == 0 {
		return nil, err
	}
	info := bitmapInfoHeader{biWidth: w, biHeight: -h, biPlanes: 1, biBitCount: 32}
	info.biSize = uint32(unsafe.Sizeof(info))
	var bits unsafe.Pointer
	bitmap, _, err := procCreateDIBSection.Call(dc, uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bitmap == 0 || bits == nil {
		_, _, _ = procDeleteDC.Call(dc)
		return nil, err
	}
	old, _, _ := procSelectObject.Call(dc, bitmap)
	return &speedPicture{dc: dc, bitmap: bitmap, old: old, w: w, h: h, bgra: unsafe.Slice((*byte)(bits), int(w)*int(h)*4)}, nil
}

func (p *speedPicture) close() {
	_, _, _ = procSelectObject.Call(p.dc, p.old)
	_, _, _ = procDeleteObject.Call(p.bitmap)
	_, _, _ = procDeleteDC.Call(p.dc)
}

// drawSpeed draws two rows like the clock's, in its font: the upload over the
// download, each with its arrow. The width is that of the longest speed, so
// nothing moves while the numbers change.
func drawSpeed(looks speedLooks) (*speedPicture, error) {
	px := func(dip float64) int32 { return int32(math.Round(dip * looks.scale)) }
	font := taskbarFont(px(12))
	defer func() { _, _, _ = procDeleteObject.Call(font) }()

	probe, err := newSpeedPicture(1, 1)
	if err != nil {
		return nil, err
	}
	old, _, _ := procSelectObject.Call(probe.dc, font)
	room := int32(0)
	for _, text := range []string{"888 KB/s", "88.8 MB/s", "888 MB/s", looks.up, looks.down} {
		room = max(room, textWidth(probe.dc, text))
	}
	_, _, _ = procSelectObject.Call(probe.dc, old)
	probe.close()

	pad, arrow := px(speedPadDip), px(speedArrowDip)
	row := min(px(speedRowDip), looks.height/2-1) // closer together on a small taskbar
	w := pad + arrow + px(speedArrowGapDip) + room + pad
	h := min(2*row+px(4), looks.height)
	top := max((h-2*row)/2-px(1), 0) // on the clock's lines
	pic, err := newSpeedPicture(w, h)
	if err != nil {
		return nil, err
	}
	old, _, _ = procSelectObject.Call(pic.dc, font)
	_, _, _ = procSetTextColor.Call(pic.dc, 0x00ffffff)
	_, _, _ = procSetBkMode.Call(pic.dc, bkTransparent)
	pic.text(looks.up, w-pad, top, top+row)
	pic.text(looks.down, w-pad, top+row, top+2*row)
	_, _, _ = procGdiFlush.Call()
	_, _, _ = procSelectObject.Call(pic.dc, old)

	out := make([]byte, len(pic.bgra))
	pic.fillBase(out, looks, float64(px(4)))
	// GDI doesn't write alpha. White text on black gives how much of each pixel
	// it covers, which then gets the color.
	for i := 0; i < len(out); i += 4 {
		if cover := pic.bgra[i+1]; cover != 0 {
			blendOver(out[i:i+4], looks.ink.numbers, float64(cover)/255)
		}
	}
	// Half a pixel in, the stem fills whole pixels.
	x, y := float64(pad+arrow/2)+0.5, float64(top)+float64(row)/2+0.5*looks.scale
	pic.arrow(out, looks.ink.up, x, y, looks.scale, true)
	pic.arrow(out, looks.ink.down, x, y+float64(row), looks.scale, false)
	copy(pic.bgra, out)
	return pic, nil
}

// arrow draws an arrow around x, y: a stem and two wings with round ends.
func (p *speedPicture) arrow(out []byte, ink color.NRGBA, x, y, scale float64, up bool) {
	tip, tail, wing := -4*scale, 4*scale, -0.6*scale
	if !up {
		tip, tail, wing = -tip, -tail, -wing
	}
	half := 0.8 * scale
	for i := 0; i < len(out); i += 4 {
		px, py := float64(i/4%int(p.w))+0.5-x, float64(i/4/int(p.w))+0.5-y
		near := min(lineDistance(px, py, 0, tail, 0, tip),
			lineDistance(math.Abs(px), py, 0, tip, 3.4*scale, wing))
		if cover := min(half+0.5-near, 1); cover > 0 {
			blendOver(out[i:i+4], ink, cover)
		}
	}
}

// lineDistance is how far x, y is from the line between two points.
func lineDistance(x, y, x0, y0, x1, y1 float64) float64 {
	dx, dy := x1-x0, y1-y0
	t := max(0, min(1, ((x-x0)*dx+(y-y0)*dy)/(dx*dx+dy*dy)))
	return math.Hypot(x-x0-t*dx, y-y0-t*dy)
}

// fillBase makes the empty part all but invisible, because the mouse goes
// through pixels that are fully transparent, and shades it under the mouse as
// the taskbar does with its own buttons.
func (p *speedPicture) fillBase(out []byte, looks speedLooks, radius float64) {
	shade := looks.ink.numbers
	shade.A = 0x16
	for i := 0; i < len(out); i += 4 {
		out[i+3] = 1
		if looks.hover {
			x, y := float64(i/4%int(p.w))+0.5, float64(i/4/int(p.w))+0.5
			dx := max(radius-x, x-(float64(p.w)-radius), 0)
			dy := max(radius-y, y-(float64(p.h)-radius), 0)
			blendOver(out[i:i+4], shade, min(max(radius+0.5-math.Hypot(dx, dy), 0), 1))
		}
	}
}

// blendOver puts ink over a premultiplied BGRA pixel.
func blendOver(px []byte, ink color.NRGBA, cover float64) {
	a := float64(ink.A) / 255 * cover
	for i, c := range [4]uint8{ink.B, ink.G, ink.R, 0xff} {
		px[i] = uint8(math.Round(float64(c)*a + float64(px[i])*(1-a)))
	}
}

func (p *speedPicture) text(text string, right, top, bottom int32) {
	u := utf16.Encode([]rune(text))
	box := winRect{Left: 0, Top: top, Right: right, Bottom: bottom}
	_, _, _ = procDrawTextW.Call(p.dc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)), uintptr(unsafe.Pointer(&box)),
		dtRight|dtVCenter|dtSingleLine|dtNoClip|dtNoPrefix)
}

func textWidth(dc uintptr, text string) int32 {
	u := utf16.Encode([]rune(text))
	var size winPoint
	_, _, _ = procGetTextExtentPoint32W.Call(dc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)), uintptr(unsafe.Pointer(&size)))
	return size.X
}

// taskbarFont is the clock's: Segoe UI Variable on Windows 11, Segoe UI before.
// GDI silently takes another font for one that isn't there, so it is asked.
func taskbarFont(height int32) uintptr {
	dc, _, _ := procCreateCompatibleDC.Call(0)
	defer func() { _, _, _ = procDeleteDC.Call(dc) }()
	var font uintptr
	for _, name := range []string{"Segoe UI Variable Small", "Segoe UI"} {
		if font != 0 {
			_, _, _ = procDeleteObject.Call(font)
		}
		lf := logfontW{lfHeight: -height, lfWeight: 400, lfQuality: antialiasedQuality}
		copyUTF16Z(lf.lfFaceName[:], name)
		font, _, _ = procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
		old, _, _ := procSelectObject.Call(dc, font)
		var got [64]uint16
		_, _, _ = procGetTextFaceW.Call(dc, uintptr(len(got)), uintptr(unsafe.Pointer(&got[0])))
		_, _, _ = procSelectObject.Call(dc, old)
		if windows.UTF16ToString(got[:]) == name {
			break
		}
	}
	return font
}
