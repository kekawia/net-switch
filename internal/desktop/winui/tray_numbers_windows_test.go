//go:build windows

package winui

import (
	"image/color"
	"testing"
	"unsafe"

	"github.com/kekawia/net-switch/internal/desktop"
)

func setTaskbarLook(t *testing.T, look *taskbarLook) {
	t.Helper()
	saved := readTaskbarLook
	readTaskbarLook = func() taskbarLook { return *look }
	t.Cleanup(func() { readTaskbarLook = saved })
}

// startNumbersTray is a tray icon whose right-click choice for numbers works,
// on a taskbar that looks as look says.
func startNumbersTray(t *testing.T, look *taskbarLook) (*fakeExplorer, *Loop, *TrayIcon) {
	t.Helper()
	explorer := installFakeExplorer(t)
	setTaskbarLook(t, look)
	loop, err := StartLoop("Net Switch test tray numbers")
	if err != nil {
		t.Fatalf("StartLoop: %v", err)
	}
	t.Cleanup(loop.Close)
	numbers := false // the UI thread's
	tray, err := NewTrayIcon(loop, TrayCallbacks{
		SpeedNumbers:    func() bool { return numbers },
		OnToggleNumbers: func() { numbers = !numbers },
	})
	if err != nil {
		t.Fatalf("NewTrayIcon: %v", err)
	}
	t.Cleanup(tray.Close)
	return explorer, loop, tray
}

func chooseNumbers(t *testing.T, loop *Loop) {
	t.Helper()
	if err := loop.Do(func() error {
		_, _ = loop.handleMessage(loop.trayHwnd, wmCommand, cmdTrayNumbers, 0)
		return nil
	}); err != nil {
		t.Fatalf("loop.Do: %v", err)
	}
}

// pixel is the color at x, y of the icon drawn on background, as the taskbar
// draws it.
func pixel(t *testing.T, loop *Loop, tray *TrayIcon, x, y int, background color.NRGBA) color.NRGBA {
	t.Helper()
	var got color.NRGBA
	if err := loop.Do(func() error {
		const size = 16
		bmi := bitmapInfoHeader{biSize: uint32(unsafe.Sizeof(bitmapInfoHeader{})), biWidth: size, biHeight: -size, biPlanes: 1, biBitCount: 32}
		var bits unsafe.Pointer
		dib, _, _ := procCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
		if dib == 0 {
			t.Fatal("CreateDIBSection failed")
		}
		defer procDeleteObject.Call(dib)
		dc, _, _ := procCreateCompatibleDC.Call(0)
		defer procDeleteDC.Call(dc)
		old, _, _ := procSelectObject.Call(dc, dib)
		defer procSelectObject.Call(dc, old)
		pixels := unsafe.Slice((*[4]byte)(bits), size*size)
		for i := range pixels {
			pixels[i] = [4]byte{background.B, background.G, background.R, 0xff}
		}
		const diNormal = 3
		if ok, _, err := user32.NewProc("DrawIconEx").Call(dc, 0, 0, tray.hIcon, size, size, 0, 0, diNormal); ok == 0 {
			t.Fatalf("DrawIconEx: %v", err)
		}
		_, _, _ = gdi32.NewProc("GdiFlush").Call()
		p := pixels[y*size+x]
		got = color.NRGBA{R: p[2], G: p[1], B: p[0], A: 0xff}
		return nil
	}); err != nil {
		t.Fatalf("loop.Do: %v", err)
	}
	return got
}

func busyView(routing bool) desktop.TrayView {
	view := desktop.TrayView{Status: "Net Switch: routing is on", Routing: routing, Lines: []desktop.LineView{
		{Label: "Cable", Working: true, Measured: true, Counted: true, Down: 28 * 1024, Up: 236 * 1024},
		{Label: "Wi-Fi stick", Working: true, Measured: true, Counted: true, Down: 21 * 1024, Up: 11 * 1024},
	}}
	if !routing {
		view.Status = "Net Switch: routing is off"
	}
	return view
}

// The choice shows at once, not with the next update a second later, and a
// second click brings the cells back exactly as they were.
func TestTrayNumbersShowWhenChosen(t *testing.T) {
	explorer, loop, tray := startNumbersTray(t, &taskbarLook{})
	if err := tray.Update(busyView(true)); err != nil {
		t.Fatal(err)
	}
	cells, cellsTip := tray.lastSig, explorer.icon().tip
	if cells != desktop.IconSignature(busyView(true)) || cellsTip != desktop.Tooltip(busyView(true)) {
		t.Fatalf("before the choice: picture %q, hover text %q", cells, cellsTip)
	}

	chooseNumbers(t, loop)
	if tip := explorer.icon().tip; tip != "Net Switch: ↓ 49 KB/s  ↑ 247 KB/s\nCable: ↓ 28 KB/s  ↑ 236 KB/s\nWi-Fi stick: ↓ 21 KB/s  ↑ 11 KB/s" {
		t.Fatalf("hover text %q", tip)
	}
	if tray.lastSig == cells {
		t.Fatal("the picture didn't change")
	}

	chooseNumbers(t, loop)
	if tray.lastSig != cells || explorer.icon().tip != cellsTip {
		t.Fatalf("turned off again: picture %q, hover text %q", tray.lastSig, explorer.icon().tip)
	}
}

// 247 over 49: the last pixel of the first row belongs to the 7, the first
// pixel is taskbar.
func TestTrayNumbersFollowTheTaskbar(t *testing.T) {
	black, white := color.NRGBA{A: 0xff}, color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff}
	blue := color.NRGBA{G: 0x67, B: 0xc0, A: 0xff}
	look := taskbarLook{}
	_, loop, tray := startNumbersTray(t, &look)
	chooseNumbers(t, loop)

	near := func(got, want color.NRGBA) bool {
		diff := func(a, b uint8) int { return max(int(a)-int(b), int(b)-int(a)) }
		return diff(got.R, want.R) <= 2 && diff(got.G, want.G) <= 2 && diff(got.B, want.B) <= 2
	}
	for _, tc := range []struct {
		name    string
		look    taskbarLook
		routing bool
		bar     color.NRGBA
		want    color.NRGBA
	}{
		{"dark", taskbarLook{}, true, black, white},
		{"dark, routing off", taskbarLook{}, false, black, color.NRGBA{R: 0x80, G: 0x80, B: 0x80}},
		{"accent color, routing off", taskbarLook{}, false, blue, color.NRGBA{R: 0x80, G: 0xb3, B: 0xe0}},
		{"light", taskbarLook{light: true}, true, white, color.NRGBA{R: 0x1a, G: 0x1a, B: 0x1a}},
		{"light, routing off", taskbarLook{light: true}, false, white, color.NRGBA{R: 0x85, G: 0x85, B: 0x85}},
		{"contrast theme", taskbarLook{contrast: true, text: color.NRGBA{R: 0xff, G: 0xff, A: 0xff}}, true, black, color.NRGBA{R: 0xff, G: 0xff}},
		{"contrast theme, routing off", taskbarLook{contrast: true, gray: color.NRGBA{G: 0xff, A: 0xff}}, false, black, color.NRGBA{G: 0xff}},
	} {
		look = tc.look
		if err := tray.Update(busyView(tc.routing)); err != nil {
			t.Fatal(err)
		}
		if tray.lastSize != 16 {
			t.Skipf("this screen shows %d pixel icons", tray.lastSize)
		}
		if got := pixel(t, loop, tray, 15, 0, tc.bar); !near(got, tc.want) {
			t.Errorf("%s: the digits are %v, want %v", tc.name, got, tc.want)
		}
		if got := pixel(t, loop, tray, 0, 0, tc.bar); !near(got, tc.bar) {
			t.Errorf("%s: beside the digits it is %v, want the taskbar's %v", tc.name, got, tc.bar)
		}
	}
}

// Without a speed there is no number to show, and 0 would say that nothing is
// using the internet.
func TestTrayKeepsItsCellsWithoutASpeed(t *testing.T) {
	explorer, loop, tray := startNumbersTray(t, &taskbarLook{})
	chooseNumbers(t, loop)
	if err := tray.Update(busyView(true)); err != nil {
		t.Fatal(err)
	}
	for _, view := range []desktop.TrayView{desktop.UnreachableTray(true), desktop.QuittingTray(), desktop.WaitingTray()} {
		if err := tray.Update(view); err != nil {
			t.Fatal(err)
		}
		if tray.lastSig != desktop.IconSignature(view) || explorer.icon().tip != desktop.Tooltip(view) {
			t.Errorf("%s: picture %q, hover text %q", view.Status, tray.lastSig, explorer.icon().tip)
		}
	}
}

func TestReadTaskbarLook(t *testing.T) {
	look := readTaskbarLook()
	if look.contrast && (look.text.A != 0xff || look.gray.A != 0xff) {
		t.Fatalf("a contrast theme without its colors: %+v", look)
	}
	if size := trayIconSize(); size < 16 || size > 64 {
		t.Fatalf("tray icon size %d", size)
	}
	t.Logf("taskbar: %+v at %d dpi, icons of %d pixels", look, taskbarDPI(), trayIconSize())
}
