//go:build windows

package winui

import (
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

var procClientToScreen = user32.NewProc("ClientToScreen")

func clientOrigin(hwnd uintptr) winPoint {
	var pt winPoint
	_, _, _ = procClientToScreen.Call(hwnd, uintptr(unsafe.Pointer(&pt)))
	return pt
}

func windowRectOf(hwnd uintptr) winRect {
	var rc winRect
	_, _, _ = procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	return rc
}

func hitTest(hwnd uintptr, x, y int32) uintptr {
	lParam := uintptr(uint16(int16(x))) | uintptr(uint16(int16(y)))<<16
	r, _, _ := procSendMessageW.Call(hwnd, wmNcHitTest, 0, lParam)
	return r
}

// The window has no caption of Windows' own: the page starts at the window's
// top, the two native helpers answer as the maximize button and the top
// edge, and the caption comes back when WebView2 can't make a title bar.
func TestWindowFrameWithoutCaption(t *testing.T) {
	t.Setenv("NETSWITCH_DISABLE_WEBVIEW2", "1")
	loop, err := StartLoop("Net Switch frame test")
	if err != nil {
		t.Fatalf("StartLoop: %v", err)
	}
	defer loop.Close()
	fallback := make(chan string, 1)
	win := NewWebView2Window(loop, WebView2Callbacks{
		URL:           func() string { return "http://127.0.0.1:1/" },
		OffscreenTest: true,
		OnFallback:    func(r string) { fallback <- r },
	})
	defer win.Close()
	if err := win.Open(""); err != nil {
		t.Fatalf("Open: %v", err)
	}
	select {
	case <-fallback:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the disabled-WebView2 fallback")
	}

	err = loop.Do(func() error {
		if win.frame.maxSink == 0 || win.frame.topSink == 0 {
			t.Fatal("the title bar's native helpers were not created")
		}
		bx, by := resizeBorder(win.hwnd)
		outer := windowRectOf(win.hwnd)
		origin := clientOrigin(win.hwnd)
		if origin.Y != outer.Top {
			t.Errorf("page starts %d px below the window's top, want 0 (no caption)", origin.Y-outer.Top)
		}
		if origin.X-outer.Left != bx {
			t.Errorf("left sizing border = %d px, want %d", origin.X-outer.Left, bx)
		}

		top := windowRectOf(win.frame.topSink)
		if top.Top != origin.Y || top.Bottom-top.Top != by || top.Left != origin.X {
			t.Errorf("top edge helper at %+v, want %d px tall at the page's top left %+v", top, by, origin)
		}
		mid := (top.Left + top.Right) / 2
		for _, c := range []struct {
			x    int32
			want uintptr
		}{{top.Left + 1, htTopLeft}, {mid, htTop}, {top.Right - 1, htTopRight}} {
			if got := hitTest(win.frame.topSink, c.x, top.Top+1); got != c.want {
				t.Errorf("top edge hit test at x=%d: %d, want %d", c.x, got, c.want)
			}
		}

		win.handleWindowMessage(`{"type":"netswitch-window","action":"max-button","rect":{"x":100.4,"y":0,"width":45.8,"height":32}}`)
		max := windowRectOf(win.frame.maxSink)
		want := winRect{Left: origin.X + 100, Top: origin.Y, Right: origin.X + 146, Bottom: origin.Y + 32}
		if max != want {
			t.Errorf("maximize helper at %+v, want %+v", max, want)
		}
		if got := hitTest(win.frame.maxSink, max.Left+5, max.Top+5); got != htMaxButton {
			t.Errorf("maximize helper hit test = %d, want HTMAXBUTTON (%d)", got, htMaxButton)
		}

		win.useNativeFrame()
		outer = windowRectOf(win.hwnd)
		origin = clientOrigin(win.hwnd)
		if origin.Y-outer.Top <= by {
			t.Errorf("after falling back to Windows' caption the page starts %d px down, want a caption above it", origin.Y-outer.Top)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// In WebView2 the page's top bar becomes the title bar: the runtime accepts
// non-client regions, the page hears that the frame is its own, and the
// maximize helper lands exactly on the button the page measured.
func TestWindowTitleBarInWebView2(t *testing.T) {
	if os.Getenv("NETSWITCH_WEBVIEW2_LOADER_DIR") == "" {
		t.Skip("NETSWITCH_WEBVIEW2_LOADER_DIR is not set")
	}
	reports := make(chan map[string]string, 4)
	reopened := make(chan struct{}, 1)
	var asked atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			asked.Store(true)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><body style="margin:0">
<button id="max" style="position:absolute;left:100px;top:0;width:46px;height:32px">max</button><script>
const wv = window.chrome.webview;
wv.addEventListener('message', (ev) => {
  let m = ev.data; if (typeof m === 'string') m = JSON.parse(m);
  if (m && m.type === 'netswitch-window') fetch('/report?frame=' + m.frame + '&dpr=' + devicePixelRatio + '&maximized=' + m.maximized);
  if (m && m.type === 'netswitch-reopened') fetch('/reopened');
});
const r = document.getElementById('max').getBoundingClientRect(), d = devicePixelRatio;
wv.postMessage(JSON.stringify({ type: 'netswitch-window', action: 'max-button', rect: { x: r.x * d, y: r.y * d, width: r.width * d, height: r.height * d } }));
wv.postMessage(JSON.stringify({ type: 'netswitch-ready' }));
</script></body></html>`))
		case "/reopened":
			reopened <- struct{}{}
		case "/report":
			q := map[string]string{}
			for k := range r.URL.Query() {
				q[k] = r.URL.Query().Get(k)
			}
			reports <- q
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	loop, err := StartLoop("Net Switch title bar test")
	if err != nil {
		t.Fatalf("StartLoop: %v", err)
	}
	defer loop.Close()
	fallback := make(chan string, 1)
	win := NewWebView2Window(loop, WebView2Callbacks{
		URL:           func() string { return srv.URL + "/" },
		OnFallback:    func(r string) { fallback <- r },
		UserDataDir:   t.TempDir(),
		OffscreenTest: true,
	})
	if err := win.Open(""); err != nil {
		t.Fatalf("Open: %v", err)
	}
	var report map[string]string
	select {
	case report = <-reports:
	case r := <-fallback:
		t.Fatalf("unexpected WebView2 fallback: %s", r)
	case <-time.After(browserStart):
		t.Fatalf("timed out waiting for the page to hear about its window: %s, page asked for = %v", startStage(win), asked.Load())
	}
	exitWatch := watchWebViewBrowserExit(t, win)
	defer exitWatch.close(t)
	exitWatch.waitForController(t)
	if args := commandLineOf(t, exitWatch.pid); !strings.Contains(args, " "+webviewBrowserArgs+" ") {
		t.Errorf("WebView2 was started without %s: %s", webviewBrowserArgs, args)
	}

	if report["frame"] != "custom" {
		t.Fatalf("page was told frame=%q, want custom (WebView2 refused non-client regions?)", report["frame"])
	}
	dpr, err := strconv.ParseFloat(report["dpr"], 64)
	if err != nil || dpr <= 0 {
		t.Fatalf("bad devicePixelRatio report %q", report["dpr"])
	}
	err = loop.Do(func() error {
		origin := clientOrigin(win.hwnd)
		got := windowRectOf(win.frame.maxSink)
		want := winRect{
			Left:   origin.X + int32(math.Round(100*dpr)),
			Top:    origin.Y,
			Right:  origin.X + int32(math.Round(146*dpr)),
			Bottom: origin.Y + int32(math.Round(32*dpr)),
		}
		if got != want {
			t.Errorf("maximize helper at %+v, want %+v (dpr %.2f)", got, want, dpr)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Minimized, the page is hidden, and shows again with its window.
	pageShown := func() bool {
		var shown int32
		comCall1(win.ctrl, 3, uintptr(unsafe.Pointer(&shown))) // get_IsVisible
		return shown != 0
	}
	const swShowMinNoActive, swShowNormalNoActivate = 7, 4
	err = loop.Do(func() error {
		for _, step := range []struct {
			show uintptr
			want bool
		}{{swShowMinNoActive, false}, {swShowNormalNoActivate, true}} {
			_, _, _ = procShowWindow.Call(win.hwnd, step.show)
			if got := pageShown(); got != step.want {
				t.Errorf("after ShowWindow(%d) the page is shown = %v, want %v", step.show, got, step.want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Closing keeps the page alive, so it needs to hear when to clear its search.
	if err := loop.Do(func() error {
		win.handleMessage(win.hwnd, wmClose, 0, 0)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := win.Open(""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reopened:
	case <-time.After(5 * time.Second):
		t.Fatal("the page did not hear that its window reopened")
	}

	// The keyboard goes on to the page when Windows gives it to the window.
	focused := func() (hwnd uintptr) {
		_ = loop.Do(func() error { hwnd, _, _ = procGetFocus.Call(); return nil })
		return hwnd
	}
	_ = loop.Do(func() error { _, _, _ = user32.NewProc("SetFocus").Call(win.hwnd); return nil })
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		hwnd := focused()
		if inside, _, _ := user32.NewProc("IsChild").Call(win.hwnd, hwnd); inside != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the keyboard stayed with %#x, want WebView2 inside the window %#x", hwnd, win.hwnd)
		}
	}
}

// Someone who picks Settings again while the window is still empty gets them, too:
// what is posted before the page listens is lost.
func TestSettingsPickedTwiceWhileThePageLoads(t *testing.T) {
	if os.Getenv("NETSWITCH_WEBVIEW2_LOADER_DIR") == "" {
		t.Skip("NETSWITCH_WEBVIEW2_LOADER_DIR is not set")
	}
	loading, picked, settings := make(chan struct{}, 4), make(chan struct{}), make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><script src="/late.js"></script>`))
		case "/late.js":
			loading <- struct{}{}
			<-picked
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = w.Write([]byte(`const wv = window.chrome.webview;
wv.addEventListener('message', (ev) => {
  let m = ev.data; if (typeof m === 'string') m = JSON.parse(m);
  if (m && m.type === 'netswitch-open-settings') fetch('/settings');
});
wv.postMessage(JSON.stringify({ type: 'netswitch-ready' }));`))
		case "/settings":
			settings <- struct{}{}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	loop, err := StartLoop("Net Switch settings test")
	if err != nil {
		t.Fatalf("StartLoop: %v", err)
	}
	defer loop.Close()
	win := NewWebView2Window(loop, WebView2Callbacks{
		URL:           func() string { return srv.URL + "/" },
		UserDataDir:   t.TempDir(),
		OffscreenTest: true,
		OnFallback:    func(reason string) { t.Logf("fallback: %s", reason) },
	})
	release := sync.OnceFunc(func() { close(picked) })
	defer release()
	if err := win.OpenSettings(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-loading:
	case <-time.After(browserStart):
		t.Fatal("the page was never asked for")
	}
	exitWatch := watchWebViewBrowserExit(t, win)
	defer exitWatch.close(t)
	exitWatch.waitForController(t)
	if err := win.OpenSettings(); err != nil {
		t.Fatal(err)
	}
	release()
	select {
	case <-settings:
	case <-time.After(20 * time.Second):
		t.Fatal("the page was never told to open its settings")
	}
}
