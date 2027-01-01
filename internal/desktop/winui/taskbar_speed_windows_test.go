//go:build windows

package winui

import (
	"image/color"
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
		x, y, fits := speedPosition(c.bar, c.tray, 100, 36, 4)
		if fits != c.fits || fits && (x != c.x || y != c.y) {
			t.Errorf("%s: %d, %d, fits %v", c.name, x, y, fits)
		}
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
				for i := 0; i < len(pic.bgra); i += 4 {
					px := pic.bgra[i : i+4]
					if px[3] == 0 || px[0] > px[3] || px[1] > px[3] || px[2] > px[3] {
						t.Fatalf("scale %v: pixel %d is %v", scale, i/4, px)
					}
					x, y := int32(i/4)%pic.w, int32(i/4)/pic.w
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
	bar.Store(newBar())

	s, err := NewTaskbarSpeed(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.loop.Do(func() error {
		s.find = func() (taskbarPlace, bool) {
			return taskbarPlace{hwnd: bar.Load(), bar: winRect{0, 0, 800, 48}, tray: winRect{600, 0, 800, 48}}, bar.Load() != 0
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

	s.Show(false)
	if on(bar.Load()) {
		t.Fatal("still shown after it was turned off")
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
