//go:build windows

package winui

import (
	"errors"
	"image/color"
	"slices"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kekawia/net-switch/internal/desktop"
)

func TestSpeedPosition(t *testing.T) {
	for _, c := range []struct {
		name      string
		bar, tray winRect
		x, y      int32
		fits      bool
	}{
		{"left of the tray", winRect{0, 1032, 1920, 1080}, winRect{1694, 1032, 1920, 1080}, 1590, 1038, true},
		{"on a screen to the left", winRect{-1920, 1032, 0, 1080}, winRect{-226, 1032, 0, 1080}, -330, 1038, true},
		{"right to left", winRect{0, 1032, 1920, 1080}, winRect{0, 1032, 226, 1080}, 230, 1038, true},
		{"above the tray", winRect{0, 0, 120, 1080}, winRect{0, 900, 120, 1080}, 10, 860, true},
		{"too narrow", winRect{0, 0, 62, 1080}, winRect{0, 900, 62, 1080}, 0, 0, false},
		{"no room", winRect{0, 1032, 300, 1080}, winRect{90, 1032, 300, 1080}, 0, 0, false},
	} {
		x, y, away, fits := speedPosition(taskbarPlace{bar: c.bar, tray: c.tray}, nil, 100, 36, 4, 0)
		if fits != c.fits || away || fits && (x != c.x || y != c.y) {
			t.Errorf("%s: %d, %d, away %v, fits %v", c.name, x, y, away, fits)
		}
	}
}

// The first version stood on the last app's button wherever the apps came near
// the tray, and took its clicks.
func TestSpeedKeepsOffTheButtons(t *testing.T) {
	// row is a taskbar 1920 wide, from its first button on, in pieces of a width.
	row := func(from int32, widths ...int32) (buttons []winRect) {
		for _, w := range widths {
			buttons = append(buttons, winRect{from, 1032, from + w, 1080})
			from += w
		}
		return buttons
	}
	apps := func(from int32, n int) []winRect { return row(from, slices.Repeat([]int32{44}, n)...) }
	join := slices.Concat[[]winRect]
	bar := winRect{0, 1032, 1920, 1080}
	trayAt := func(x int32) winRect { return winRect{x, 1032, 1920, 1080} }
	startAt := func(x int32) winRect { return winRect{x, 1032, x + 45, 1080} }
	flip := func(r winRect) winRect { return winRect{1920 - r.Right, r.Top, 1920 - r.Left, r.Bottom} }
	turn := func(r winRect) winRect { return winRect{r.Top - 1032, r.Left, r.Bottom - 1032 + 52, r.Right} }

	for _, c := range []struct {
		name        string
		tray, start winRect
		buttons     []winRect
		spare       int32
		x           int32 // -1: no room
		away        bool
	}{
		// Measured on a real taskbar: 14 centered buttons, 16 icons in the tray.
		{"58 pixels beside the tray", trayAt(1208), startAt(533), join(row(533, 45, 44, 44), apps(666, 11), apps(1208, 16)), 0, 4, true},
		{"centered with room", trayAt(1694), startAt(700), apps(700, 12), 0, 1604, false},
		{"just enough room", trayAt(1208), startAt(500), row(500, 45, 569), 0, 1118, false},
		{"one pixel short", trayAt(1208), startAt(500), row(500, 45, 570), 0, 4, true},
		{"widgets at the far end", trayAt(1208), startAt(533), join(row(6, 150), apps(533, 14)), 0, 160, true},
		{"widgets leave no room", trayAt(1208), startAt(240), join(row(6, 150), row(240, 960)), 0, -1, false},
		{"buttons on the left", trayAt(1694), startAt(0), apps(0, 20), 0, 1604, false},
		{"buttons on the left, widgets beside the tray", trayAt(1694), startAt(0), join(apps(0, 20), row(1540, 150)), 0, 1450, false},
		{"a full taskbar", trayAt(1694), startAt(0), apps(0, 37), 0, -1, false},
		{"away, and only just room to come back", trayAt(1208), startAt(500), row(500, 45, 569), 44, 4, true},
		{"away, and room for another app", trayAt(1208), startAt(500), row(500, 45, 525), 44, 1118, false},
	} {
		place := taskbarPlace{bar: bar, tray: c.tray, start: c.start}
		x, y, away, fits := speedPosition(place, c.buttons, 86, 36, 4, c.spare)
		if fits != (c.x >= 0) || away != c.away || fits && (x != c.x || y != 1038) {
			t.Errorf("%s: %d, %d, away %v, fits %v", c.name, x, y, away, fits)
		}

		// The same taskbar in a right-to-left language, and standing upright.
		var flipped, turned []winRect
		for _, b := range c.buttons {
			flipped, turned = append(flipped, flip(b)), append(turned, turn(b))
		}
		place = taskbarPlace{bar: bar, tray: flip(c.tray), start: flip(c.start)}
		if x, _, away, fits := speedPosition(place, flipped, 86, 36, 4, c.spare); fits != (c.x >= 0) || away != c.away || fits && x != 1920-86-c.x {
			t.Errorf("%s, right to left: %d, away %v, fits %v", c.name, x, away, fits)
		}
		place = taskbarPlace{bar: turn(bar), tray: turn(c.tray), start: turn(c.start)}
		if x, y, away, fits := speedPosition(place, turned, 36, 86, 4, c.spare); fits != (c.x >= 0) || away != c.away || fits && (y != c.x || x != 32) {
			t.Errorf("%s, upright: %d, %d, away %v, fits %v", c.name, x, y, away, fits)
		}
	}
}

// With a touch screen the taskbar's window is higher than what people see of it.
func TestSpeedStaysOnTheVisibleStrip(t *testing.T) {
	place := taskbarPlace{bar: winRect{0, 1020, 1920, 1080}, tray: winRect{1694, 1020, 1920, 1080}, start: winRect{700, 1032, 745, 1080}}
	if top, bottom := place.strip(); top != 1032 || bottom != 1080 {
		t.Errorf("the strip is %d to %d", top, bottom)
	}
	if _, y, _, fits := speedPosition(place, nil, 86, 36, 4, 0); !fits || y != 1038 {
		t.Errorf("at %d, fits %v", y, fits)
	}
	place.start = winRect{}
	if top, bottom := place.strip(); top != 1020 || bottom != 1080 {
		t.Errorf("without Start the strip is %d to %d", top, bottom)
	}
}

// Asks Windows about a taskbar of this test's own, with two ordinary buttons.
func TestWatchTaskbarButtons(t *testing.T) {
	explorer, err := StartLoop("fake Explorer")
	if err != nil {
		t.Fatal(err)
	}
	defer explorer.Close()
	var bar uintptr
	want := []winRect{{10, 4, 54, 44}, {54, 4, 98, 44}}
	_ = explorer.Do(func() error {
		class, _ := windows.UTF16PtrFromString("NetSwitchTrayWindow")
		button, _ := windows.UTF16PtrFromString("BUTTON")
		bar, _, _ = procCreateWindowExW.Call(wsExToolWindow|wsExNoActivate, uintptr(unsafe.Pointer(class)), 0, wsPopup,
			0, 0, 800, 48, 0, 0, explorer.hInstance, 0)
		for _, r := range want {
			_, _, _ = procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(button)), 0, wsChild|0x10000000, // WS_VISIBLE
				uintptr(r.Left), uintptr(r.Top), uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), bar, 0, explorer.hInstance, 0)
		}
		_, _, _ = procShowWindow.Call(bar, 4) // SW_SHOWNOACTIVATE
		return nil
	})
	defer func() { _ = explorer.Do(func() error { _, _, _ = procDestroyWindow.Call(bar); return nil }) }()

	ask, answers, ended := make(chan uintptr, 1), make(chan []winRect, 1), make(chan struct{})
	go func() {
		watchTaskbarButtons(ask, func(buttons []winRect, err error) {
			if err != nil {
				t.Error(err)
			}
			answers <- buttons
		})
		close(ended)
	}()
	for range 3 {
		ask <- bar
		got := <-answers
		slices.SortFunc(got, func(a, b winRect) int { return int(a.Left - b.Left) })
		if !slices.Equal(got, want) {
			t.Fatalf("buttons at %v, want %v", got, want)
		}
	}
	close(ask)
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("still watching")
	}
}

func TestDrawSpeed(t *testing.T) {
	for _, look := range []taskbarLook{{}, {light: true}} {
		for _, scale := range []float64{1, 1.25, 1.5, 2, 3} {
			for _, bar := range []float64{30, 48} {
				looks := speedLooks{up: "0 KB/s", down: "999 KB/s", ink: look.ink(true), scale: scale, height: int32(bar * scale)}
				pic, err := drawSpeed(looks)
				if err != nil {
					t.Fatal(err)
				}
				inked := [2]int{} // per row
				up, down := rgb(0x3cc8ea), rgb(0xf5b13d)
				if look.light {
					up, down = rgb(0x087f9f), rgb(0xa86400)
				}
				arrows := [2]bool{}
				for i := 0; i < len(pic.bgra); i += 4 {
					px := pic.bgra[i : i+4]
					if px[3] == 0 || px[0] > px[3] || px[1] > px[3] || px[2] > px[3] {
						t.Fatalf("scale %v: pixel %d is %v", scale, i/4, px)
					}
					x, y := int32(i/4)%pic.w, int32(i/4)/pic.w
					for row, ink := range []color.NRGBA{up, down} {
						if px[3] == 0xff && px[0] == ink.B && px[1] == ink.G && px[2] == ink.R && y*2/pic.h == int32(row) {
							arrows[row] = true
						}
					}
					if px[3] > 100 {
						inked[y*2/pic.h]++
						if x == 0 || x == pic.w-1 || y == 0 || y == pic.h-1 {
							t.Errorf("scale %v on a taskbar of %v: something is cut off at %d, %d", scale, bar, x, y)
						}
					}
				}
				if pic.h > looks.height || inked[0] == 0 || inked[1] == 0 {
					t.Errorf("scale %v on a taskbar of %v: height %d, ink %v", scale, bar, pic.h, inked)
				}
				if !arrows[0] || !arrows[1] {
					t.Errorf("scale %v on a taskbar of %v: an arrow isn't in its color: %v", scale, bar, arrows)
				}
				wide := pic.w
				pic.close()
				for _, text := range []string{"\u2013", "<1 KB/s", "11.1 MB/s", "99.9 MB/s", "125 MB/s"} {
					looks.up = text
					if pic, err = drawSpeed(looks); err != nil {
						t.Fatal(err)
					}
					if pic.w != wide {
						t.Errorf("%q changes the width from %d to %d", text, wide, pic.w)
					}
					pic.close()
				}
			}
		}
	}
}

// The readout has to come back on a new taskbar, as after a crash of Explorer.
func TestTaskbarSpeedFollowsTheTaskbar(t *testing.T) {
	explorer, err := StartLoop("fake Explorer")
	if err != nil {
		t.Fatal(err)
	}
	defer explorer.Close()
	newBar := func() uintptr {
		var bar uintptr
		_ = explorer.Do(func() error {
			class, _ := windows.UTF16PtrFromString("NetSwitchTrayWindow")
			bar, _, _ = procCreateWindowExW.Call(wsExToolWindow|wsExNoActivate, uintptr(unsafe.Pointer(class)), 0, wsPopup,
				0, 0, 800, 48, 0, 0, explorer.hInstance, 0)
			_, _, _ = procShowWindow.Call(bar, 4) // SW_SHOWNOACTIVATE
			return nil
		})
		if bar == 0 {
			t.Fatal("no fake taskbar")
		}
		return bar
	}
	destroy := func(bar uintptr) {
		_ = explorer.Do(func() error { _, _, _ = procDestroyWindow.Call(bar); return nil })
	}
	var bar atomic.Uintptr
	var crowded atomic.Bool
	ended := make(chan struct{})
	bar.Store(newBar())

	s, err := NewTaskbarSpeed(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Whoever looks for the tray icon's window by its class must not find ours.
	var class [64]uint16
	_, _, _ = user32.NewProc("GetClassNameW").Call(s.loop.trayHwnd, uintptr(unsafe.Pointer(&class[0])), uintptr(len(class)))
	if got := windows.UTF16ToString(class[:]); got != speedLoopClass {
		t.Errorf("the readout's hidden window is a %q", got)
	}
	_ = s.loop.Do(func() error {
		s.find = func() (taskbarPlace, bool) {
			return taskbarPlace{hwnd: bar.Load(), bar: winRect{0, 0, 800, 48}, tray: winRect{600, 0, 800, 48}, start: winRect{200, 0, 245, 48}}, bar.Load() != 0
		}
		s.watch = func(ask <-chan uintptr, answer func([]winRect, error)) {
			defer close(ended)
			for range ask {
				if crowded.Load() {
					answer([]winRect{{200, 0, 560, 48}}, nil)
				} else {
					answer(nil, errors.New("Windows doesn't say"))
				}
			}
		}
		return nil
	})
	on := func(want uintptr) bool {
		var ok bool
		_ = s.loop.Do(func() error {
			parent, _, _ := procGetAncestor.Call(s.hwnd, gaParent)
			shown, _, _ := procIsWindowVisible.Call(s.hwnd)
			ok = s.hwnd != 0 && parent == want && shown != 0
			return nil
		})
		return ok
	}
	wait := func(what string, done func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}

	s.Update(desktop.TrayView{Routing: true})
	if on(bar.Load()) {
		t.Fatal("shown before it was turned on")
	}
	s.Show(true)
	wait("not shown", func() bool { return on(bar.Load()) })

	old := bar.Swap(0)
	destroy(old)
	time.Sleep(speedLook + 200*time.Millisecond) // a while without a taskbar
	bar.Store(newBar())
	wait("not on the new taskbar", func() bool { return on(bar.Load()) })

	// A new taskbar while the old one is still there.
	old = bar.Swap(newBar())
	wait("still on the old taskbar", func() bool { return on(bar.Load()) })
	destroy(old)

	// The apps' buttons come near the tray.
	left := func() (x int32) {
		_ = s.loop.Do(func() error {
			var at, on winRect
			_, _, _ = procGetWindowRect.Call(s.hwnd, uintptr(unsafe.Pointer(&at)))
			_, _, _ = procGetWindowRect.Call(bar.Load(), uintptr(unsafe.Pointer(&on)))
			x = at.Left - on.Left
			return nil
		})
		return x
	}
	if x := left(); x < 400 {
		t.Errorf("at %d, want it beside the tray", x)
	}
	crowded.Store(true)
	_ = s.loop.Do(func() error { s.asked = time.Time{}; return nil })
	wait("still on the buttons", func() bool { x := left(); return x > 0 && x < 200 })

	s.Show(false)
	if on(bar.Load()) {
		t.Fatal("still shown after it was turned off")
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("still asks for the buttons after it was turned off")
	}
	destroy(bar.Load())
}

func setTaskbarLook(t *testing.T, look *taskbarLook) {
	t.Helper()
	saved := readTaskbarLook
	readTaskbarLook = func() taskbarLook { return *look }
	t.Cleanup(func() { readTaskbarLook = saved })
}

func TestTaskbarInk(t *testing.T) {
	yellow, green := color.NRGBA{R: 0xff, G: 0xff, A: 0xff}, color.NRGBA{G: 0xff, A: 0xff}
	white, black := color.NRGBA{0xff, 0xff, 0xff, 0xff}, color.NRGBA{0x1a, 0x1a, 0x1a, 0xff}
	gray, lightGray := color.NRGBA{0xff, 0xff, 0xff, 0x80}, color.NRGBA{A: 0x7a}
	contrast := taskbarLook{contrast: true, text: yellow, gray: green}
	for _, c := range []struct {
		name    string
		look    taskbarLook
		routing bool
		want    speedInk
	}{
		{"dark", taskbarLook{}, true, speedInk{white, rgb(0x3cc8ea), rgb(0xf5b13d)}},
		{"dark, routing off", taskbarLook{}, false, speedInk{gray, gray, gray}},
		{"light", taskbarLook{light: true}, true, speedInk{black, rgb(0x087f9f), rgb(0xa86400)}},
		{"light, routing off", taskbarLook{light: true}, false, speedInk{lightGray, lightGray, lightGray}},
		{"contrast theme", contrast, true, speedInk{yellow, yellow, yellow}},
		{"contrast theme, routing off", contrast, false, speedInk{green, green, green}},
	} {
		if got := c.look.ink(c.routing); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// The tests above pretend to be Windows. This one asks it, so a wrong call ends
// here and not on somebody's taskbar.
func TestReadTaskbarLook(t *testing.T) {
	t.Logf("taskbar: %+v at %d dpi, icons of %d pixels", readTaskbarLook(), taskbarDPI(), trayIconSize())
}

func TestParseChoice(t *testing.T) {
	for raw, want := range map[string]struct {
		name   string
		on, ok bool
	}{
		`{"type":"netswitch-choice","name":"speedBar","on":true}`:              {"speedBar", true, true},
		`"{\"type\":\"netswitch-choice\",\"name\":\"speedBar\",\"on\":false}"`: {"speedBar", false, true},
		`{"type":"netswitch-choice","name":"speedBar"}`:                        {},
		`{"type":"netswitch-choice","name":"speedBar","on":"yes"}`:             {},
		`{"type":"netswitch-choice","on":true}`:                                {},
		`nonsense`:                                                             {},
	} {
		if name, on, ok := parseChoice(raw); name != want.name || on != want.on || ok != want.ok {
			t.Errorf("%s: %q, %v, %v", raw, name, on, ok)
		}
	}
}
