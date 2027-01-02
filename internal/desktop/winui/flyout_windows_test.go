//go:build windows

package winui

import (
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kekawia/net-switch/internal/desktop"
)

// startGdip starts GDI+ for a test that draws without a window loop.
func startGdip(t *testing.T) {
	t.Helper()
	var token uintptr
	input := gdiplusStartupInput{GdiplusVersion: 1}
	if status, _, _ := procGdiplusStartup.Call(uintptr(unsafe.Pointer(&token)), uintptr(unsafe.Pointer(&input)), 0); status != 0 {
		t.Fatalf("GdiplusStartup: status %d", status)
	}
	t.Cleanup(func() { _, _, _ = procGdiplusShutdown.Call(token) })
}

func testRenderer(t *testing.T, view desktop.FlyoutView, look flyoutLook, dark bool, scale float64) *flyoutRenderer {
	t.Helper()
	hdc, _, _ := procGetDC.Call(0)
	fonts := loadFlyoutFonts(hdc, scale)
	_, _, _ = procReleaseDC.Call(0, hdc)
	r := &flyoutRenderer{painter: newPainter(dark, scale, fonts), view: view, look: look}
	t.Cleanup(func() {
		r.close()
		fonts.dispose()
	})
	return r
}

// drawFlyout renders a view the way the panel shows it.
func drawFlyout(t *testing.T, view desktop.FlyoutView, look flyoutLook, dark bool, scale float64) (*image.NRGBA, *flyoutRenderer) {
	t.Helper()
	r := testRenderer(t, view, look, dark, scale)
	return drawn(t, &r.painter, flyoutWidthDip, r.panel), r
}

// drawn is the picture a painter makes.
func drawn(t *testing.T, r *painter, width float64, draw func() float32) *image.NRGBA {
	t.Helper()
	hBmp, w, h, err := r.render(width, draw, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _, _ = procDeleteObject.Call(hBmp) }()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for off := 0; off < len(img.Pix); off += 4 {
		img.Pix[off+0] = r.bgra[off+2]
		img.Pix[off+1] = r.bgra[off+1]
		img.Pix[off+2] = r.bgra[off+0]
		img.Pix[off+3] = 255
	}
	return img
}

// boardState is the state the approved designs of the panel show: three lines
// sharing, with Firefox on the Wi-Fi stick.
func boardState() map[string]any {
	const kb, mb, gb = 1024.0, 1024.0 * 1024, 1024.0 * 1024 * 1024
	rate := func(down, up float64) map[string]any { return map[string]any{"down": down, "up": up} }
	return map[string]any{
		"routing": map[string]any{"status": "on", "wanted": true, "measuring": true},
		"combine": map[string]any{"on": true, "active": true},
		"lines": []any{
			map[string]any{"id": "cable", "label": "Cable", "alias": "Ethernet", "kind": "wired", "main": true, "connected": true, "ping": 18.0, "target": "cable", "rate": rate(853*kb, 58*kb)},
			map[string]any{"id": "wifi", "label": "Wi-Fi stick", "alias": "Wi-Fi 2", "kind": "wifi", "connected": true, "ping": 31.0, "target": "wifi", "rate": rate(1.9*mb, 67*kb)},
			map[string]any{
				"id": "phone", "label": "Phone", "alias": "Ethernet 3", "kind": "phone", "metered": true, "connected": true, "ping": 54.0, "target": "phone", "rate": rate(537*kb, 21*kb),
				"usage": map[string]any{"bytes": 7.9 * gb}, "cap": map[string]any{"bytes": 10 * gb, "period": "month"},
			},
		},
		"apps": []any{
			map[string]any{"name": "Steam", "path": `C:\Steam\steam.exe`, "sortScore": 300.0, "rate": rate(2.2*mb, 66*kb)},
			map[string]any{"name": "Firefox", "path": `C:\Firefox\firefox.exe`, "line": "wifi", "sortScore": 200.0, "rate": rate(750*kb, 28*kb)},
		},
	}
}

// boardWith changes the board's state before the panel is made from it.
func boardWith(change func(state map[string]any, lines, apps []any)) desktop.FlyoutView {
	state := boardState()
	change(state, state["lines"].([]any), state["apps"].([]any))
	return desktop.FlyoutFromState(state)
}

// The panel has the approved designs' width and heights, in both themes. Set
// NETSWITCH_FLYOUT_SNAPSHOT_DIR to look at the pictures.
func TestFlyoutMatchesTheBoards(t *testing.T) {
	startGdip(t)
	everyDay := desktop.FlyoutFromState(boardState())
	many := boardWith(func(state map[string]any, lines, _ []any) {
		lines = append(lines,
			map[string]any{"id": "vpn", "label": "Proton VPN", "vpn": true, "onlyChosen": true, "connected": true, "ping": 31.0, "target": "vpn", "rate": map[string]any{"down": 0.0}},
			map[string]any{"id": "nl", "label": "NL proxy", "proxy": map[string]any{"protocol": "socks5", "server": "127.0.0.1:1080"}, "connected": true, "ping": 19.0, "target": "nl", "rate": map[string]any{"down": 0.0}},
			map[string]any{"id": "spare", "label": "Spare", "kind": "other", "connected": true, "ping": 19.0, "target": "spare", "rate": map[string]any{"down": 0.0}},
		)
		state["lines"] = lines
	})
	worst := boardWith(func(state map[string]any, lines, apps []any) {
		lines[0].(map[string]any)["label"] = "The old fibre line downstairs"
		lines[2].(map[string]any)["ping"] = 1234.0
		apps[0].(map[string]any)["name"] = "Microsoft Visual Studio Installer Background Download Service"
		apps[1].(map[string]any)["blocked"] = true
		state["routing"] = map[string]any{"status": "error", "wanted": true, "error": "Net Switch could not start its network adapter because another program is still using it. Close other VPN or network tools, then turn routing on again. If it keeps happening, restart Windows and try once more before reinstalling."}
	})
	fast := boardWith(func(_ map[string]any, lines, apps []any) {
		lines[0].(map[string]any)["label"] = "The old fibre line downstairs"
		lines[2].(map[string]any)["ping"] = 1234.0
		for _, row := range []any{lines[0], lines[2], apps[0]} {
			row.(map[string]any)["rate"] = map[string]any{"down": 999 * 1024.0 * 1024, "up": 999 * 1024.0 * 1024}
		}
		apps[0].(map[string]any)["name"] = "Microsoft Visual Studio Installer Background Download Service"
	})
	limit := func(down, up float64) map[string]any { return map[string]any{"on": true, "down": down, "up": up} }
	for _, c := range []struct {
		name   string
		view   desktop.FlyoutView
		look   flyoutLook
		height int // the board's, or 0 where there is none
	}{
		{"every-day", everyDay, flyoutLook{}, 502},
		{"fast", fast, flyoutLook{}, 0},
		{"cable-down", boardWith(func(_ map[string]any, lines, _ []any) {
			cable := lines[0].(map[string]any)
			cable["connected"], cable["ping"], cable["target"], cable["rate"] = false, nil, "wifi", map[string]any{"down": 0.0}
		}), flyoutLook{}, 519},
		{"routing-off", boardWith(func(state map[string]any, _, _ []any) {
			state["routing"] = map[string]any{"status": "off", "wanted": false}
		}), flyoutLook{}, 377},
		{"gave-up", boardWith(func(state map[string]any, _, _ []any) {
			state["routing"] = map[string]any{"status": "error", "wanted": false, "error": "Routing failed five times in ten minutes, so Net Switch stopped trying. Press Turn on to start it again.\nengine connection closed"}
		}), flyoutLook{}, 0},
		{"paused-by-vpn", boardWith(func(state map[string]any, _, _ []any) {
			state["routing"] = map[string]any{"status": "error", "wanted": true, "error": "Proton VPN's kill switch blocks Net Switch. Routing is paused so your VPN keeps working.", "vpnFirewall": map[string]any{"steppedOut": true, "blocker": "Proton VPN"}}
		}), flyoutLook{}, 0},
		{"not-responding", desktop.UnavailableFlyout("Net Switch isn’t responding."), flyoutLook{}, 147},
		{"cut-off", boardWith(func(_ map[string]any, _, apps []any) {
			apps[1].(map[string]any)["blocked"], apps[1].(map[string]any)["limit"] = true, limit(1153434, 0)
		}), flyoutLook{}, 502},
		{"limited", boardWith(func(_ map[string]any, _, apps []any) { apps[0].(map[string]any)["limit"] = limit(1153434, 0) }), flyoutLook{}, 518},
		{"limited-both-ways", boardWith(func(_ map[string]any, _, apps []any) {
			apps[0].(map[string]any)["limit"], apps[1].(map[string]any)["limit"] = limit(1153434, 51200), limit(0, 204800)
		}), flyoutLook{}, 534},
		{"failed-click", everyDay, flyoutLook{errMsg: "Net Switch isn’t responding.", hover: "routing", keyboard: "combine"}, 0},
		{"many-lines", many, flyoutLook{hover: "more"}, 0},
		{"worst", worst, flyoutLook{}, 0},
		{"no-line", desktop.FlyoutFromState(map[string]any{"routing": map[string]any{"status": "off"}}), flyoutLook{}, 0},
		{"quitting", everyDay, flyoutLook{quitting: true}, 0},
	} {
		for _, dark := range []bool{true, false} {
			theme := map[bool]string{true: "dark", false: "light"}[dark]
			for _, scale := range []float64{1, 1.5, 2} {
				img, r := drawFlyout(t, c.view, c.look, dark, scale)
				name := fmt.Sprintf("%s-%s-%gx", c.name, theme, scale)
				if got, want := img.Rect.Dx(), int(math.Round(flyoutWidthDip*scale)); got != want {
					t.Errorf("%s: width %d, want %d", name, got, want)
				}
				if got, want := img.Rect.Dy(), int(math.Round(float64(c.height)*scale)); c.height != 0 && got != want {
					t.Errorf("%s: height %d, want the board's %d", name, got, want)
				}
				for _, hit := range r.hits {
					if b := hit.bounds; b.x < 0 || b.x+b.w > flyoutWidthDip || b.w <= 0 || float64(b.y+b.h)*scale > float64(img.Rect.Dy()) {
						t.Errorf("%s: %s is outside the panel: %+v", name, hit.action.Key, b)
					}
					// Only a line name that doesn't fit its choice gets a tooltip.
					if c.name == "every-day" && strings.HasPrefix(hit.action.Key, "app:") && hit.tip != "" {
						t.Errorf("%s: %q is cut", name, hit.tip)
					}
				}
				if dir := os.Getenv("NETSWITCH_FLYOUT_SNAPSHOT_DIR"); dir != "" {
					writePNG(t, filepath.Join(dir, name+".png"), img)
				}
			}
		}
	}
}

func writePNG(t *testing.T, path string, img image.Image) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
}

func keys(hits []flyoutHit) []string {
	out := make([]string, 0, len(hits))
	for _, hit := range hits {
		out = append(out, hit.action.Key)
	}
	return out
}

// What can be clicked, in the order Tab walks it.
func TestFlyoutActions(t *testing.T) {
	startGdip(t)
	steam, firefox := `C:\Steam\steam.exe`, `C:\Firefox\firefox.exe`
	_, r := drawFlyout(t, desktop.FlyoutFromState(boardState()), flyoutLook{}, true, 1)
	want := []string{"open", "combine"}
	for _, path := range []string{steam, firefox} {
		for _, line := range []string{"", "cable", "wifi", "phone"} {
			want = append(want, "app:"+path+":"+line)
		}
	}
	want = append(want, "routing", "quit")
	if got := keys(r.hits); !reflect.DeepEqual(got, want) {
		t.Fatalf("keys = %q, want %q", got, want)
	}
	for _, hit := range r.hits {
		var body map[string]any
		switch hit.action.Key {
		case "combine", "routing":
			body = map[string]any{"on": false}
		case "app:" + steam + ":cable":
			body = map[string]any{"path": steam, "line": "cable"}
		case "app:" + firefox + ":":
			body = map[string]any{"path": firefox, "line": nil}
		case "app:" + steam + ":", "app:" + firefox + ":wifi":
			if hit.action.Endpoint != "" {
				t.Errorf("the choice %s is already on would be sent again", hit.action.Key)
			}
			continue
		default:
			continue
		}
		if !reflect.DeepEqual(hit.action.Body, body) {
			t.Errorf("%s sends %v, want %v", hit.action.Key, hit.action.Body, body)
		}
	}

	_, r = drawFlyout(t, desktop.UnavailableFlyout("Net Switch isn’t responding."), flyoutLook{}, true, 1)
	if got := keys(r.hits); !reflect.DeepEqual(got, []string{"open", "open-window"}) {
		t.Errorf("not responding: keys = %q", got)
	}
	_, r = drawFlyout(t, desktop.FlyoutFromState(boardState()), flyoutLook{quitting: true}, true, 1)
	if len(r.hits) != 0 {
		t.Errorf("quitting: keys = %q, want none", keys(r.hits))
	}

	hidden := boardWith(func(_ map[string]any, _, apps []any) {
		for _, app := range apps {
			app.(map[string]any)["hidden"] = true
		}
	})
	_, r = drawFlyout(t, hidden, flyoutLook{}, true, 1)
	if got := keys(r.hits); !reflect.DeepEqual(got, []string{"open", "combine", "routing", "quit"}) {
		t.Errorf("all apps hidden: keys = %q", got)
	}

	// An app Net Switch can't move keeps its track, without a click on it.
	fixed := boardWith(func(_ map[string]any, _, apps []any) { apps[0].(map[string]any)["switchable"] = false })
	_, r = drawFlyout(t, fixed, flyoutLook{}, true, 1)
	for _, key := range keys(r.hits) {
		if strings.HasPrefix(key, "app:"+steam) {
			t.Errorf("an app that can't be moved can be clicked: %s", key)
		}
	}
	if !noteSays(r, "Steam can’t be moved") {
		t.Errorf("no tooltip says the app can't be moved: %+v", r.notes)
	}
}

// With more lines than fit side by side, the one an app is on takes the room
// up to Change, and a name that still doesn't fit is whole in its tooltip.
func TestFlyoutChosenLine(t *testing.T) {
	startGdip(t)
	for _, c := range []struct {
		name string
		cut  bool
	}{
		{"Weekend phone on 4G", false},
		{"Wi-Fi stick on the upstairs network behind the old printer", true},
	} {
		view := boardWith(func(state map[string]any, lines, _ []any) {
			lines[1].(map[string]any)["label"] = c.name
			state["lines"] = append(lines, map[string]any{"id": "spare", "label": "Spare", "kind": "other", "connected": true, "target": "spare"})
		})
		for _, scale := range []float64{1, 1.5, 2} {
			_, r := drawFlyout(t, view, flyoutLook{}, true, scale)
			if got := noteSays(r, c.name); got != c.cut {
				t.Errorf("%q at %gx: cut = %v, want %v", c.name, scale, got, c.cut)
			}
		}
	}
}

func noteSays(r *flyoutRenderer, text string) bool {
	for _, note := range r.notes {
		if note.tip == text {
			return true
		}
	}
	return false
}

// Windows took the panel as something to show hover texts for, and keeps the
// text it is given.
func TestFlyoutTooltip(t *testing.T) {
	loop, err := StartLoop("Net Switch tooltip test")
	if err != nil {
		t.Fatal(err)
	}
	defer loop.Close()
	f, err := NewFlyoutWindow(loop, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = loop.Do(func() error {
		const ttmGetToolCount, ttmGetTextW = 0x040D, 0x0438
		if n, _, _ := procSendMessageW.Call(f.tipHwnd, ttmGetToolCount, 0, 0); n != 1 {
			t.Errorf("the tooltip serves %d windows, want the panel", n)
		}
		f.setTooltipText("Open Net Switch")
		var got [80]uint16
		ti := f.toolInfo(&got[0])
		_, _, _ = procSendMessageW.Call(f.tipHwnd, ttmGetTextW, uintptr(len(got)), uintptr(unsafe.Pointer(&ti)))
		if text := windows.UTF16ToString(got[:]); text != "Open Net Switch" {
			t.Errorf("the tooltip says %q", text)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A click beside the open panel goes to the window that was clicked: the panel
// closes without bringing some other window to the front on its way out.
func TestFlyoutClosesWithoutActivatingAnother(t *testing.T) {
	loop, err := StartLoop("Net Switch closing test")
	if err != nil {
		t.Fatal(err)
	}
	defer loop.Close()
	f, err := NewFlyoutWindow(loop, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	class, err := windows.UTF16PtrFromString("NetSwitchWebViewWindow")
	if err != nil {
		t.Fatal(err)
	}
	var bystander uintptr
	var activated []string
	err = loop.Do(func() error {
		open := func(name string) uintptr {
			hwnd, _, _ := procCreateWindowExW.Call(wsExToolWindow, uintptr(unsafe.Pointer(class)), 0,
				wsPopup, ^uintptr(31999), ^uintptr(31999), 10, 10, 0, 0, loop.hInstance, 0)
			if hwnd == 0 {
				t.Fatalf("no window for the %s", name)
			}
			loop.registerHwnd(hwnd)
			loop.setChildProc(hwnd, func(_ uintptr, msg uint32, wParam, _ uintptr) (bool, uintptr) {
				if msg == wmActivate && uint16(wParam) != 0 {
					activated = append(activated, name)
				}
				return false, 0
			})
			_, _, _ = procShowWindow.Call(hwnd, swShow)
			return hwnd
		}
		clicked := open("clicked window")
		bystander = open("bystander")
		defer func() {
			for _, hwnd := range []uintptr{clicked, bystander} {
				loop.setChildProc(hwnd, nil)
				loop.unregisterHwnd(hwnd)
				_, _, _ = procDestroyWindow.Call(hwnd)
			}
		}()
		f.ToggleAt(1, 1)
		activated = nil
		_, _, _ = user32.NewProc("SetActiveWindow").Call(clicked)
		if f.visible {
			t.Error("the panel is still open")
		}
		if active, _, _ := user32.NewProc("GetActiveWindow").Call(); active != clicked {
			t.Errorf("window %#x is active, want the clicked one, %#x (bystander %#x)", active, clicked, bystander)
		}
		if !reflect.DeepEqual(activated, []string{"clicked window"}) {
			t.Errorf("activated %q, want only the clicked window", activated)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A click shows at once, and is confirmed by the state that already has it.
func TestFlyoutShowsAChoiceAtOnce(t *testing.T) {
	view := desktop.FlyoutFromState(boardState())
	steam := view.Apps[0]
	phone := view.Options[3]
	shared := view.Options[0]

	next, waiting := withChoice(view, flyoutOptionAction(steam, phone))
	if !waiting || next.Apps[0].Choice == nil || *next.Apps[0].Choice != "phone" || view.Apps[0].Choice != nil {
		t.Errorf("to the phone: waiting=%v, shown %v, the state's own view %v", waiting, next.Apps[0].Choice, view.Apps[0].Choice)
	}
	if _, waiting = withChoice(next, flyoutOptionAction(steam, phone)); waiting {
		t.Error("the app is on the phone, still waiting")
	}
	if _, waiting = withChoice(view, flyoutOptionAction(steam, shared)); waiting {
		t.Error("the app is already on Shared")
	}

	cut := view
	cut.Apps = []desktop.FlyoutApp{steam}
	cut.Apps[0].Blocked = true
	if next, waiting = withChoice(cut, flyoutOptionAction(steam, shared)); !waiting || next.Apps[0].Blocked {
		t.Errorf("a cut-off app back on Shared: waiting=%v, still blocked %v", waiting, next.Apps[0].Blocked)
	}

	off := FlyoutAction{Key: "routing", Endpoint: "/api/routing", Body: map[string]any{"on": false}}
	if next, waiting = withChoice(view, off); !waiting || next.RoutingWanted {
		t.Errorf("turn off: waiting=%v, wanted %v", waiting, next.RoutingWanted)
	}
	if _, waiting = withChoice(next, off); waiting {
		t.Error("routing is off, still waiting")
	}
	apart := FlyoutAction{Key: "combine", Endpoint: "/api/combine", Body: map[string]any{"on": false}}
	if next, waiting = withChoice(view, apart); !waiting || next.CombineOn {
		t.Errorf("stop combining: waiting=%v, on %v", waiting, next.CombineOn)
	}
}

func TestFlyoutWrapsText(t *testing.T) {
	startGdip(t)
	r := testRenderer(t, desktop.FlyoutView{}, flyoutLook{}, true, 1)
	text := "Routing is off. Every app uses Windows’ normal connection."
	bmp, err := r.onBitmap(1, 1, func() {
		lines, whole := r.wrap(text, r.fonts.text, flyoutInner, flyoutMaxMessage)
		if !whole || len(lines) != 2 || strings.Join(lines, " ") != text {
			t.Errorf("two lines: %q, whole %v", lines, whole)
		}
		for _, line := range lines {
			if width := r.measure(line, r.fonts.text); width > flyoutInner {
				t.Errorf("%q is %g wide", line, width)
			}
		}
		if lines, whole = r.wrap(text, r.fonts.text, 100, 2); whole || len(lines) != 2 || strings.Join(lines, " ") != text {
			t.Errorf("cut at two lines: %q, whole %v", lines, whole)
		}
		long := strings.Repeat("x", 400)
		if lines, whole = r.wrap(long, r.fonts.text, 100, 2); !whole || len(lines) != 1 || lines[0] != long {
			t.Errorf("one long word: %d lines, whole %v", len(lines), whole)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = procDeleteObject.Call(bmp)
}

// A text cut with "…" keeps the letters that are left where they were: GDI+'s
// own cutting spread them over the whole width.
func TestFlyoutCutsText(t *testing.T) {
	startGdip(t)
	const whole, kept = "Fibre from the basement router", "Fibre from the"
	for _, scale := range []float64{1, 1.25, 1.5, 2} {
		r := testRenderer(t, desktop.FlyoutView{}, flyoutLook{}, true, scale)
		row := int(40 * scale)
		bmp, err := r.onBitmap(int(300*scale), 2*row, func() {
			font := r.fonts.name
			width := r.measure("Fibre from the bas", font)
			cut := r.fit(whole, font, width)
			if !strings.HasPrefix(cut, kept) || !strings.HasSuffix(cut, "…") || r.measure(cut, font) > width {
				t.Errorf("%gx: %q is %g wide, want it cut at %g", scale, cut, r.measure(cut, font), width)
			}
			if got := r.fit(whole, font, r.measure(whole, font)); got != whole {
				t.Errorf("%gx: %q was cut to %q with room for all of it", scale, whole, got)
			}
			r.caption(whole, font, r.theme.ink, 10, 20, 280, gpAlignNear)
			r.caption(whole, font, r.theme.ink, 10, 60, width, gpAlignNear)
			same := int(float64(10+r.measure(kept, font)-2) * scale)
			for y := range row {
				for x := range same {
					if a, b := (y*r.widthPx+x)*4, ((y+row)*r.widthPx+x)*4; [4]byte(r.bgra[a:a+4]) != [4]byte(r.bgra[b:b+4]) {
						t.Errorf("%gx: the letters left moved, first at %d,%d", scale, x, y)
						return
					}
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = procDeleteObject.Call(bmp)
	}
}

// Every icon the panel names has a drawing that stays on its 24x24 grid, a
// stroke's half width from the edge.
func TestFlyoutGlyphs(t *testing.T) {
	for _, name := range []string{"app-window", "power", "alert", "up", "info", "wired", "wifi", "phone", "other", "vpn", "proxy"} {
		strokes := flyoutGlyphs()[name]
		if len(strokes) == 0 {
			t.Errorf("%s: no strokes", name)
		}
		for _, stroke := range strokes {
			for _, p := range stroke {
				if !(p.x >= 0.9 && p.x <= 23.1 && p.y >= 0.9 && p.y <= 23.1) {
					t.Fatalf("%s leaves its grid at %+v", name, p)
				}
			}
		}
	}
}

func TestFlyoutPicture(t *testing.T) {
	startGdip(t)
	icon := image.NewNRGBA(image.Rect(0, 0, 32, 32))
	red := color.NRGBA{R: 200, G: 40, B: 40, A: 255}
	for i := 0; i < len(icon.Pix); i += 4 {
		copy(icon.Pix[i:], []byte{red.R, red.G, red.B, red.A})
	}
	view := desktop.FlyoutFromState(boardState())
	view.Apps[0].Icon = icon
	plain, r := drawFlyout(t, desktop.FlyoutFromState(boardState()), flyoutLook{}, true, 1)
	img, _ := drawFlyout(t, view, flyoutLook{}, true, 1)
	// The app's icon sits 8 above its track of choices.
	top := 0
	for _, hit := range r.hits {
		if strings.HasPrefix(hit.action.Key, "app:") {
			top = int(hit.bounds.y) - 3 - 8 - 20
			break
		}
	}
	if got := img.NRGBAAt(flyoutPad+10, top+10); got != red {
		t.Errorf("middle of the icon = %v, want %v", got, red)
	}
	if got, want := img.NRGBAAt(flyoutPad, top), plain.NRGBAAt(flyoutPad, top); got != want {
		t.Errorf("the icon's corner isn't cut: %v, want %v", got, want)
	}
	if got := averageColor(image.NewNRGBA(image.Rect(0, 0, 4, 4)), 0, 0, 4, 4); got != (color.NRGBA{}) {
		t.Errorf("an empty picture averages to %v", got)
	}
}

// The panel opens on the side of the screen that was clicked.
func TestFlyoutPosition(t *testing.T) {
	for _, c := range []struct {
		name    string
		work    winRect
		anchorX int32
		x, y    int32
	}{
		{"the icon", winRect{0, 0, 1920, 1032}, 1224, 1536, 490},
		{"the speeds at the other end", winRect{0, 0, 1920, 1032}, 47, 12, 490},
		{"on a screen to the left", winRect{-1920, 0, 0, 1032}, -1873, -1908, 490},
		{"a small screen", winRect{0, 0, 380, 500}, 300, 12, 12},
	} {
		if x, y := flyoutPosition(c.work, c.anchorX, 372, 530, 12); x != c.x || y != c.y {
			t.Errorf("%s: %d, %d, want %d, %d", c.name, x, y, c.x, c.y)
		}
	}
}
