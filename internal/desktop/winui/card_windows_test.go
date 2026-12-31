//go:build windows

package winui

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/kekawia/net-switch/internal/desktop"
)

// cardLine is a line as Net Switch reports it.
func cardLine(name, kind string, down, up float64, more map[string]any) map[string]any {
	line := map[string]any{"id": name, "label": name, "kind": kind, "connected": true, "rate": map[string]any{"down": down, "up": up}}
	for key, value := range more {
		line[key] = value
	}
	return line
}

func cardState(status string, lines ...any) desktop.TrayView {
	return desktop.TrayFromState(map[string]any{"routing": map[string]any{"status": status}, "lines": lines})
}

// homeView is the state on the approved drawing. Each speed is rounded by
// itself, so 26 and 6 make 31.
func homeView() desktop.TrayView {
	const kb = 1024.0
	return cardState("on", cardLine("Cable", "wired", 60*kb, 25.6*kb, nil), cardLine("Wi-Fi stick", "wifi", 8*kb, 5.5*kb, nil))
}

// hoverTest is a tray icon with a pretend Explorer and a pretend mouse.
type hoverTest struct {
	*testing.T
	explorer *fakeExplorer
	loop     *Loop
	tray     *TrayIcon
	mouseOn  bool // the UI thread's
}

func startHoverTest(t *testing.T) *hoverTest {
	h := &hoverTest{T: t, explorer: installFakeExplorer(t)}
	setTaskbarLook(t, &taskbarLook{})
	saved := iconUnderMouse
	t.Cleanup(func() { iconUnderMouse = saved })
	// Off every screen, where nobody's work is covered.
	at := iconPlace{icon: winRect{-20000, -20000, -19968, -19952}, holder: winRect{-21000, -20000, -19000, -19952}}
	iconUnderMouse = func(uintptr) (iconPlace, bool) { return at, h.mouseOn }
	h.loop, h.tray = startTestTray(t)
	if err := h.tray.Update(homeView()); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *hoverTest) do(step func()) {
	h.Helper()
	if err := h.loop.Do(func() error { step(); return nil }); err != nil {
		h.Fatal(err)
	}
}

func (h *hoverTest) explorerSends(events ...uintptr) {
	for _, event := range events {
		_, _ = h.loop.handleMessage(h.loop.trayHwnd, wmTrayCallback, 0, event)
	}
}

// rested lets the time pass that the mouse has to rest, and the card look.
func (h *hoverTest) rested() {
	h.tray.card.since = time.Now().Add(-cardWait)
	h.tray.card.look()
}

func (h *hoverTest) want(open bool, when string) {
	h.Helper()
	on, _, _ := procIsWindowVisible.Call(h.tray.card.hwnd)
	if (on != 0) != open {
		h.Errorf("%s: the card is on the screen: %v, want %v", when, on != 0, open)
	}
}

func TestCardOpensWhileTheMouseRests(t *testing.T) {
	h := startHoverTest(t)
	h.do(func() {
		if !h.explorer.icon().showTip {
			t.Error("without a mouse, Windows' own text is off: the keyboard gets an empty one")
		}
		h.explorerSends(wmMouseMove)
		if h.tray.card.over {
			t.Error("a move that arrived after the mouse had left counts")
		}

		h.mouseOn = true
		h.explorerSends(wmMouseMove)
		if h.explorer.icon().showTip {
			t.Error("Windows' own text opens beside the card")
		}
		if h.explorer.icon().tip == "" {
			t.Error("screen readers have no text to read")
		}
		h.tray.card.look()
		h.want(false, "the mouse has only just come")
		h.rested()
		h.want(true, "the mouse rests")
	})
	if err := h.tray.Balloon("Wi-Fi stick is down", "Its apps use the Cable.", true); err != nil {
		t.Fatal(err)
	}
	if h.explorer.icon().showTip {
		t.Error("a notification turned Windows' own text on under the card")
	}
	h.do(func() {
		h.mouseOn = false
		h.explorerSends(ninPopupClose)
		h.want(false, "the mouse has left")
	})
	updateTray(t, h.tray, 1)
	if h.explorer.icon().showTip {
		t.Error("Windows' text is back while its empty one is still open, so it flashes up")
	}
	// No update comes while Net Switch doesn't answer.
	for end := time.Now().Add(20 * time.Second); !h.explorer.icon().showTip; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("Windows' own text stays off for the keyboard")
		}
	}
}

// Nobody calls look here: the card's own timer opens it, and closes it when the
// icon goes away under a mouse at rest, which Explorer doesn't report.
func TestCardLooksByItself(t *testing.T) {
	h := startHoverTest(t)
	wait := func(open bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			var on uintptr
			h.do(func() { on, _, _ = procIsWindowVisible.Call(h.tray.card.hwnd) })
			if (on != 0) == open {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("after 20 s the card is on the screen: %v", on != 0)
			}
		}
	}
	came := time.Now()
	h.do(func() {
		h.mouseOn = true
		h.explorerSends(wmMouseMove)
	})
	wait(true)
	if rest := time.Since(came); rest < cardWait {
		t.Errorf("the card opened after %v", rest)
	}
	h.do(func() { h.mouseOn = false })
	wait(false)
}

func TestCardMakesRoom(t *testing.T) {
	h := startHoverTest(t)
	panel, err := NewFlyoutWindow(h.loop, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(panel.Close)
	open := func() {
		h.mouseOn = true
		h.explorerSends(wmMouseMove)
		h.rested()
		h.want(true, "the mouse rests")
	}
	gone := func() {
		h.mouseOn = false
		h.tray.card.look()
	}
	h.do(func() {
		for name, event := range map[string]uintptr{"left click": wmLButtonDown, "right click": wmRButtonDown, "Enter": ninKeySelect, "tap": ninSelect} {
			open()
			h.explorerSends(event)
			h.want(false, name)
			h.explorerSends(wmMouseMove)
			h.rested()
			h.want(false, name+", and the mouse still there")
			gone()
		}

		_, _, _ = procShowWindow.Call(panel.hwnd, swShowNA)
		h.mouseOn = true
		h.explorerSends(wmMouseMove)
		h.rested()
		h.want(false, "the panel is open")
		_, _, _ = procShowWindow.Call(panel.hwnd, swHide)
		gone()

		open()
		h.explorer.restart()
		_, _ = h.loop.handleMessage(h.loop.trayHwnd, h.loop.taskbarCreated, 0, 0)
		h.want(false, "the taskbar has restarted")
	})
}

// Where Windows' own text can't be replaced, or shouldn't, it stays.
func TestCardLeavesWindowsText(t *testing.T) {
	h := startHoverTest(t)
	look := taskbarLook{contrast: true}
	setTaskbarLook(t, &look)
	try := func(name string) {
		h.explorerSends(wmMouseMove)
		h.rested()
		h.want(false, name)
		if h.tray.card.over || !h.explorer.icon().showTip {
			t.Errorf("%s: Windows' own text is off", name)
		}
	}
	h.do(func() {
		h.mouseOn = true
		try("a contrast theme")
		look = taskbarLook{}
		h.tray.version4 = false
		try("an icon that Windows treats as an old one")
	})
	for _, c := range []struct {
		build    uint32
		revision uint64
		want     bool
	}{{19045, 1, true}, {22000, 3260, false}, {22621, 1342, false}, {22621, 1343, true}, {22631, 1, true}, {26300, 10251, true}} {
		if got := buildTakesCards(c.build, c.revision); got != c.want {
			t.Errorf("Windows build %d.%d: %v, want %v", c.build, c.revision, got, c.want)
		}
	}
}

// The open card follows the speeds and grows with its rows, up from the taskbar.
func TestCardFollowsTheSpeeds(t *testing.T) {
	h := startHoverTest(t)
	box := func() (r winRect) {
		_, _, _ = procGetWindowRect.Call(h.tray.card.hwnd, uintptr(unsafe.Pointer(&r)))
		return r
	}
	// The open window's picture, as a sum: it changes when a speed does.
	picture := func() uint32 {
		sum := crc32.NewIEEE()
		dc, _, _ := procGetDC.Call(h.tray.card.hwnd)
		defer procReleaseDC.Call(h.tray.card.hwnd, dc)
		// One row of pixels through the numbers of all lines together.
		for x := uintptr(150); x < 330; x++ {
			c, _, _ := gdi32.NewProc("GetPixel").Call(dc, x, 103)
			_ = binary.Write(sum, binary.LittleEndian, uint32(c))
		}
		return sum.Sum32()
	}
	var before, after winRect
	var slow, fast uint32
	h.do(func() {
		h.mouseOn = true
		h.explorerSends(wmMouseMove)
		h.rested()
		before, slow = box(), picture()
	})
	if err := h.tray.Update(cardState("on", cardLine("Cable", "wired", 5e6, 7e6, nil), cardLine("Wi-Fi stick", "wifi", 1, 1, nil))); err != nil {
		t.Fatal(err)
	}
	h.do(func() { fast = picture() })
	if slow == fast {
		t.Error("the open card still shows the old speeds")
	}
	if err := h.tray.Update(cardState("on", cardLine("Cable", "wired", 1, 1, nil), cardLine("Wi-Fi stick", "wifi", 1, 1, nil), cardLine("Phone", "phone", 1, 1, nil))); err != nil {
		t.Fatal(err)
	}
	h.do(func() {
		after = box()
		h.want(true, "after an update")
		h.explorerSends(wmLButtonDown)
	})
	if after.Bottom-after.Top <= before.Bottom-before.Top || after.Right-after.Left != before.Right-before.Left {
		t.Errorf("a third line made the card %+v, from %+v", after, before)
	}
	updateTray(t, h.tray, 3)
	h.do(func() { h.want(false, "an update after a click") })
}

func TestCardPosition(t *testing.T) {
	const w, h, gap = 340, 199, 12
	for _, c := range []struct {
		name         string
		icon, holder winRect
		work         winRect
		x, y         int32
	}{
		{"taskbar at the bottom", winRect{1290, 1032, 1322, 1080}, winRect{0, 1032, 1920, 1080}, winRect{0, 0, 1920, 1032}, 1136, 821},
		{"icon near the corner", winRect{1880, 1032, 1912, 1080}, winRect{0, 1032, 1920, 1080}, winRect{0, 0, 1920, 1032}, 1568, 821},
		{"hidden icons", winRect{1286, 975, 1326, 1015}, winRect{1269, 958, 1343, 1032}, winRect{0, 0, 1920, 1032}, 1136, 747},
		{"taskbar on top", winRect{1290, 0, 1322, 48}, winRect{0, 0, 1920, 48}, winRect{0, 48, 1920, 1080}, 1136, 60},
		{"taskbar on the left", winRect{0, 900, 62, 932}, winRect{0, 0, 62, 1080}, winRect{62, 0, 1920, 1080}, 74, 816},
		{"taskbar on the right", winRect{1858, 1000, 1920, 1032}, winRect{1858, 0, 1920, 1080}, winRect{0, 0, 1858, 1080}, 1506, 869},
		{"taskbar that hides itself", winRect{1290, 1032, 1322, 1080}, winRect{0, 1032, 1920, 1080}, winRect{0, 0, 1920, 1080}, 1136, 821},
		{"screen to the left of the main one", winRect{-600, 1032, -568, 1080}, winRect{-1920, 1032, 0, 1080}, winRect{-1920, 0, 0, 1032}, -754, 821},
	} {
		if x, y := cardPosition(iconPlace{c.icon, c.holder}, c.work, w, h, gap); x != c.x || y != c.y {
			t.Errorf("%s: %d,%d, want %d,%d", c.name, x, y, c.x, c.y)
		}
	}
}

func drawCard(t *testing.T, view desktop.TrayView, dark bool, scale float64) *image.NRGBA {
	t.Helper()
	var fonts scaledFonts
	r := &cardRenderer{painter: newPainter(dark, scale, fonts.at(scale)), card: desktop.CardFromView(view)}
	defer fonts.dispose()
	defer r.close()
	return drawn(t, &r.painter, cardWidthDip, r.draw)
}

// The light, the pictures and the speeds are where the drawing has them, in
// its colors.
func TestCardColors(t *testing.T) {
	startGdip(t)
	const mb = 1024.0 * 1024
	img := drawCard(t, cardState("on", cardLine("Cable", "wired", 3*mb, mb, nil),
		cardLine("Wi-Fi stick", "wifi", 0, 0, map[string]any{"connected": false, "problem": "no internet"})), true, 1)
	has := func(area image.Rectangle, c color.NRGBA) bool {
		for y := area.Min.Y; y < area.Max.Y; y++ {
			for x := area.Min.X; x < area.Max.X; x++ {
				if img.NRGBAAt(x, y) == c {
					return true
				}
			}
		}
		return false
	}
	theme := &flyoutDark
	for name, c := range map[string]struct {
		area image.Rectangle
		c    color.NRGBA
		want bool
	}{
		"yellow light on top":   {image.Rect(230, 20, 250, 36), theme.warn, true},
		"no green one":          {image.Rect(0, 0, 340, 60), theme.good, false},
		"download arrow":        {image.Rect(155, 67, 172, 83), theme.ink, true},
		"upload arrow":          {image.Rect(268, 67, 283, 83), theme.ink, true},
		"total download":        {image.Rect(156, 89, 232, 117), theme.ink, true},
		"total upload":          {image.Rect(250, 89, 326, 117), theme.ink, true},
		"cable's download":      {image.Rect(156, 123, 232, 151), theme.ink, true},
		"cable's upload":        {image.Rect(250, 123, 326, 151), theme.ink, true},
		"light of what's wrong": {image.Rect(50, 176, 62, 195), theme.warn, true},
		"a dash, not a speed":   {image.Rect(156, 157, 326, 195), theme.ink, false},
	} {
		if has(c.area, c.c) != c.want {
			t.Errorf("%s: want %v", name, c.want)
		}
	}
}

// The card has the approved drawing's size in every situation on it, in both
// themes. Set NETSWITCH_FLYOUT_SNAPSHOT_DIR to look at the pictures.
func TestCardMatchesTheDrawing(t *testing.T) {
	startGdip(t)
	const kb, mb = 1024.0, 1024.0 * 1024
	unread := map[string]any{"rate": nil}
	vpn := map[string]any{"vpn": true}
	for _, c := range []struct {
		name   string
		view   desktop.TrayView
		height int
	}{
		{"home", homeView(), 199},
		{"vpn", cardState("on", cardLine("Cable", "wired", 3.3*mb, 124*kb, nil), cardLine("Wi-Fi stick", "wifi", 12.2*mb, 900*kb, nil),
			cardLine("Phone", "phone", 120*kb, 8*kb, nil), cardLine("Work VPN", "", 2.9*mb, 30*kb, vpn)), 277},
		{"trouble", cardState("on", cardLine("Phone", "phone", 3.3*mb, 124*kb, map[string]any{"exhausted": true}),
			cardLine("Cable", "wired", 0, 0, map[string]any{"connected": false, "problem": "no address"}),
			cardLine("Wi-Fi stick", "wifi", 2*kb, 1*kb, map[string]any{"connected": false, "problem": "no internet"})), 263},
		{"five", cardState("on", cardLine("Office fibre line on the second floor", "wired", 2.9*mb, 86*kb, nil), cardLine("Wi-Fi stick", "wifi", 1.4*mb, 43*kb, nil),
			cardLine("Phone", "phone", 120*kb, 8*kb, nil), cardLine("Wi-Fi stick 2", "wifi", 301*kb, 38*kb, nil), cardLine("LTE box", "other", 95*kb, 4*kb, nil)), 301},
		{"off", cardState("off", cardLine("Cable", "wired", 68*kb, 31*kb, nil), cardLine("Wi-Fi stick", "wifi", 900, 0, nil)), 199},
		{"stopped", cardState("error", cardLine("Cable", "wired", 68*kb, 31*kb, nil), cardLine("Wi-Fi stick", "wifi", 900, 0, nil)), 199},
		{"started", cardState("starting", cardLine("Cable", "wired", 0, 0, unread), cardLine("Wi-Fi stick", "wifi", 0, 0, unread)), 199},
		{"one-line", cardState("on", cardLine("Cable", "wired", 11.9*mb, 1.1*mb, nil)), 131},
		{"fastest", cardState("on", cardLine("Cable", "wired", 999*mb, 888*mb, nil), cardLine("Wi-Fi stick", "wifi", 99*mb, 88.8*mb, nil)), 199},
		{"not-running", desktop.UnreachableTray(false), 66},
		{"quitting", desktop.QuittingTray(), 56},
	} {
		for _, dark := range []bool{true, false} {
			for _, scale := range []float64{1, 1.25, 1.5, 1.75, 2, 2.25, 2.5, 3} {
				img := drawCard(t, c.view, dark, scale)
				name := fmt.Sprintf("card-%s-%s-%gx", c.name, map[bool]string{true: "dark", false: "light"}[dark], scale)
				want := image.Pt(int(math.Round(cardWidthDip*scale)), int(math.Round(float64(c.height)*scale)))
				if got := img.Rect.Size(); got != want {
					t.Errorf("%s: size %v, want the drawing's %v", name, got, want)
				}
				if dir := os.Getenv("NETSWITCH_FLYOUT_SNAPSHOT_DIR"); dir != "" {
					writePNG(t, filepath.Join(dir, name+".png"), img)
				}
			}
		}
	}
}
