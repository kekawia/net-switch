//go:build windows

package winui

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image/color"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/kekawia/net-switch/internal/desktop"
	"golang.org/x/sys/windows"
)

func TestNotifyIconDataSize64(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if got := unsafe.Sizeof(notifyIconDataW{}); got != 976 {
			t.Fatalf("notifyIconDataW size = %d, want 976 on 64-bit Windows", got)
		}
	}
}

func TestIconHIconCreation(t *testing.T) {
	views := []desktop.TrayView{
		desktop.WaitingTray(),
		desktop.TrayFromState(boardState()),
		desktop.UnreachableTray(false),
	}
	for _, size := range []int{16, 20, 24, 32} {
		for _, v := range views {
			h, err := iconFromImage(desktop.PaintIconNRGBA(v, size))
			if err != nil {
				t.Fatalf("iconFromImage(%d): %v", size, err)
			}
			if h == 0 {
				t.Fatalf("iconFromImage(%d) returned 0", size)
			}
			DestroyHIcon(h)
		}
	}
}

// The window's taskbar button shows the same logo as the shortcuts, whose
// picture is assets/net-switch.ico: one 256x256 drawing, bottom row first.
func TestLogoIconMatchesTheShortcuts(t *testing.T) {
	ico, err := os.ReadFile(filepath.Join("..", "..", "..", "assets", "net-switch.ico"))
	if err != nil {
		t.Fatal(err)
	}
	pixels := ico[binary.LittleEndian.Uint32(ico[18:])+40:]
	logo := logoImage(256)
	away := 0
	for y := range 256 {
		for x := range 256 {
			at := ((255-y)*256 + x) * 4
			want := color.NRGBA{R: pixels[at+2], G: pixels[at+1], B: pixels[at], A: pixels[at+3]}
			got := logo.NRGBAAt(x, y)
			if got != want && (got.A != 0 || want.A != 0) {
				away++
			}
		}
	}
	// Edges and rounded corners are smoothed a little differently.
	if away > 256*256/20 {
		t.Errorf("%d of %d pixels differ from the shortcuts' logo", away, 256*256)
	}

	for _, size := range []int{16, 20, 24, 32, 40, 48} {
		logo := logoImage(size)
		if dir := os.Getenv("NETSWITCH_FLYOUT_SNAPSHOT_DIR"); dir != "" {
			writePNG(t, filepath.Join(dir, fmt.Sprintf("logo-%d.png", size)), logo)
		}
		// Both bars show, apart from each other, in colors of their own.
		column := size * 10 / 32
		var seen []color.NRGBA
		for y := range size {
			if c := logo.NRGBAAt(column, y); c.A == 255 && (len(seen) == 0 || seen[len(seen)-1] != c) {
				seen = append(seen, c)
			}
		}
		tile, amber, blue := rgb(0x141619), rgb(0xf0b23e), rgb(0x4cc3e8)
		if want := []color.NRGBA{tile, amber, tile, blue, tile}; !slices.Equal(seen, want) {
			t.Errorf("logo at %d, top to bottom = %v, want %v", size, seen, want)
		}
		icon, err := createLogoIcon(size)
		if err != nil {
			t.Errorf("createLogoIcon(%d): %v", size, err)
		}
		DestroyHIcon(icon)
	}
}

func TestTrayAndFlyoutLoopTaskbarCreated(t *testing.T) {
	loop, err := StartLoop("Net Switch test tray")
	if err != nil {
		t.Fatalf("StartLoop: %v", err)
	}
	defer loop.Close()

	var clicked atomic.Int32
	tray, err := NewTrayIcon(loop, TrayCallbacks{
		OnToggleFlyout: func(_, _ int32) { clicked.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewTrayIcon: %v", err)
	}
	defer tray.Close()

	flyout, err := NewFlyoutWindow(loop, func(FlyoutAction) {})
	if err != nil {
		t.Fatalf("NewFlyoutWindow: %v", err)
	}
	defer flyout.Close()

	flyout.SetView(desktop.FlyoutFromState(boardState()))
	if err := tray.Update(desktop.TrayFromState(boardState())); err != nil {
		t.Fatalf("tray.Update: %v", err)
	}

	// Simulate Explorer broadcasting TaskbarCreated and verify safe recovery on UI thread.
	err = loop.Do(func() error {
		if loop.taskbarCreated != 0 {
			_, _ = loop.handleMessage(loop.trayHwnd, loop.taskbarCreated, 0, 0)
		}
		// Synthetic tray left click invokes callback.
		_, _ = loop.handleMessage(loop.trayHwnd, wmTrayCallback, 0, ninSelect)
		return nil
	})
	if err != nil {
		t.Fatalf("loop.Do: %v", err)
	}
	if clicked.Load() != 1 {
		t.Fatalf("tray click count = %d, want 1", clicked.Load())
	}
}

// One left click on a version 4 icon arrives as Windows 11 delivered it on
// 2026-11-28: button down, button up, then NIN_SELECT. The flyout must toggle
// once; toggling on both opened it and closed it again 4 ms later.
func TestTrayClickTogglesTheFlyoutOnce(t *testing.T) {
	loop, err := StartLoop("Net Switch test tray click")
	if err != nil {
		t.Fatalf("StartLoop: %v", err)
	}
	defer loop.Close()

	var toggles atomic.Int32
	tray, err := NewTrayIcon(loop, TrayCallbacks{
		OnToggleFlyout: func(_, _ int32) { toggles.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewTrayIcon: %v", err)
	}
	defer tray.Close()

	send := func(version4 bool, events ...uintptr) int32 {
		t.Helper()
		toggles.Store(0)
		if err := loop.Do(func() error {
			tray.version4 = version4
			for _, ev := range events {
				_, _ = loop.handleMessage(loop.trayHwnd, wmTrayCallback, 0, ev)
			}
			return nil
		}); err != nil {
			t.Fatalf("loop.Do: %v", err)
		}
		return toggles.Load()
	}
	for _, c := range []struct {
		name     string
		version4 bool
		events   []uintptr
	}{
		{"mouse click, version 4", true, []uintptr{wmLButtonDown, wmLButtonUp, ninSelect}},
		{"Enter or Space on the icon, version 4", true, []uintptr{ninKeySelect}},
		{"mouse click without version 4", false, []uintptr{wmLButtonDown, wmLButtonUp}},
	} {
		if got := send(c.version4, c.events...); got != 1 {
			t.Errorf("%s: flyout toggled %d times, want once", c.name, got)
		}
	}
}

func TestWebView2EndToEndAndFallback(t *testing.T) {
	// 1. Disabled/fallback path via environment override.
	t.Run("FallbackWhenDisabled", func(t *testing.T) {
		t.Setenv("NETSWITCH_DISABLE_WEBVIEW2", "1")
		loop, err := StartLoop("Net Switch fallback test")
		if err != nil {
			t.Fatalf("StartLoop: %v", err)
		}
		defer loop.Close()

		got := make(chan string, 1)
		win := NewWebView2Window(loop, WebView2Callbacks{
			URL:           func() string { return "http://127.0.0.1:1/" },
			OffscreenTest: true,
			OnFallback: func(reason string) {
				got <- reason
			},
		})
		defer win.Close()
		if err := win.Open(""); err != nil {
			t.Fatalf("Open: %v", err)
		}
		select {
		case r := <-got:
			if r == "" {
				t.Fatal("expected non-empty fallback reason")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for WebView2 fallback")
		}
	})

	// 2. Real offscreen WebView2 host test using staged WebView2Loader.dll.
	if os.Getenv("NETSWITCH_WEBVIEW2_LOADER_DIR") == "" {
		t.Skip("NETSWITCH_WEBVIEW2_LOADER_DIR is not set")
	}

	var mu sync.Mutex
	token := "tok-initial-1"
	var forceOne401 atomic.Bool
	forceOne401.Store(true)
	apiSeenToken := make(chan string, 8)
	blockedExternal := make(chan string, 4)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><body><script>
const wv = window.chrome && window.chrome.webview;
let tok = "";
async function pollState() {
  const res = await fetch('/api/state', { headers: { 'X-Token': tok }, credentials: 'omit' });
  if (res.status === 401 && wv) {
    wv.postMessage(JSON.stringify({ type: 'netswitch-refresh-token' }));
  }
}
if (wv) {
  wv.addEventListener('message', async (ev) => {
    let msg = ev.data;
    if (typeof msg === 'string') msg = JSON.parse(msg);
    if (msg && msg.type === 'netswitch-session' && msg.token) {
      tok = msg.token;
      await pollState();
      if (!window.__navTried) {
        window.__navTried = true;
        setTimeout(() => { window.open('https://example.com/blocked-popup', '_blank'); }, 50);
      }
    } else if (msg && msg.type === 'netswitch-token' && msg.token) {
      tok = msg.token;
      await pollState();
    }
  });
  wv.postMessage(JSON.stringify({ type: 'netswitch-ready' }));
}
</script></body></html>`))
		case "/api/state":
			gotTok := r.Header.Get("X-Token")
			mu.Lock()
			cur := token
			mu.Unlock()
			if forceOne401.CompareAndSwap(true, false) || gotTok != cur {
				apiSeenToken <- "401:" + gotTok
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			apiSeenToken <- "200:" + gotTok
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	loop, err := StartLoop("Net Switch WebView2 test")
	if err != nil {
		t.Fatalf("StartLoop: %v", err)
	}
	defer loop.Close()

	var refreshCount atomic.Int32
	fallbackCh := make(chan string, 2)
	win := NewWebView2Window(loop, WebView2Callbacks{
		URL: func() string { return srv.URL + "/" },
		Token: func() string {
			mu.Lock()
			defer mu.Unlock()
			return token
		},
		OnRefreshToken: func(context.Context) (string, bool) {
			refreshCount.Add(1)
			mu.Lock()
			token = "tok-refreshed-2"
			cur := token
			mu.Unlock()
			return cur, true
		},
		OpenExternal: func(uri string) error {
			blockedExternal <- uri
			return nil
		},
		OnFallback: func(reason string) {
			fallbackCh <- reason
		},
		UserDataDir:   t.TempDir(),
		OffscreenTest: true,
	})
	defer win.Close()

	if err := win.Open(""); err != nil {
		t.Fatalf("win.Open: %v", err)
	}

	deadline := time.Now().Add(browserStart)
	got401 := false
	gotRefreshed := false
	for !got401 || !gotRefreshed {
		select {
		case evt := <-apiSeenToken:
			if evt == "401:tok-initial-1" {
				got401 = true
			}
			if evt == "200:tok-refreshed-2" {
				gotRefreshed = true
			}
		case reason := <-fallbackCh:
			if strings.Contains(strings.ToLower(reason), "not installed") || strings.Contains(strings.ToLower(reason), "unavailable") {
				t.Skipf("Edge WebView2 runtime unavailable on this machine: %s", reason)
			}
			t.Fatalf("unexpected WebView2 fallback: %s", reason)
		case <-time.After(time.Until(deadline)):
			t.Fatalf("timed out waiting for WebView2 401->refresh->200 sequence (got401=%v gotRefreshed=%v): %s", got401, gotRefreshed, startStage(win))
		}
	}
	if refreshCount.Load() != 1 {
		t.Fatalf("refreshCount = %d, want 1", refreshCount.Load())
	}

	// Verify put_Bounds -> get_Bounds round-trip on active architecture (amd64 / arm64).
	bounds, err := win.Bounds()
	if err != nil {
		t.Fatalf("Bounds: %v", err)
	}
	if bounds.Right-bounds.Left <= 0 || bounds.Bottom-bounds.Top <= 0 {
		t.Fatalf("unexpected WebView2 controller bounds: %+v", bounds)
	}
	// Controller.Close is asynchronous with respect to the browser process
	// group. Keep the environment alive until its exit event releases the UDF.
	exitWatch := watchWebViewBrowserExit(t, win)
	defer exitWatch.close(t)
	exitWatch.waitForController(t)

	// Verify external https:// popup/link intercepted cleanly by OpenExternal without navigating inside WebView2.
	select {
	case ext := <-blockedExternal:
		if ext != "https://example.com/blocked-popup" {
			t.Fatalf("unexpected external URI: %q", ext)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for NewWindowRequested interception")
	}

	// Verify ProcessFailed recreates 3 times, then falls back on 4th crash within 5 min.
	for i := 0; i < 3; i++ {
		win.TriggerTestCrash()
		// Each injected failure must finish recreating its controller before
		// the next failure, so there is no unobserved pending creation at close.
		exitWatch.waitForController(t)
	}
	select {
	case r := <-fallbackCh:
		t.Fatalf("fallback triggered early after 3 crashes: %s", r)
	default:
	}
	win.TriggerTestCrash()
	select {
	case r := <-fallbackCh:
		if !strings.Contains(r, "3 times") {
			t.Fatalf("unexpected 4th-crash fallback reason: %q", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("expected fallback after 4th WebView2 crash")
	}
}

// During an update the older Net Switch can still be closing when the new one
// opens its window. WebView2 refuses the new window until the old one, which
// runs with other settings, has left the folder they share.
func TestWindowWaitsForOlderWindowInWebView2(t *testing.T) {
	if os.Getenv("NETSWITCH_WEBVIEW2_LOADER_DIR") == "" {
		t.Skip("NETSWITCH_WEBVIEW2_LOADER_DIR is not set")
	}
	dir := t.TempDir()
	open := func(name, browserArgs string) (*WebView2Window, chan struct{}, chan string) {
		asked, fallback := make(chan struct{}, 4), make(chan string, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				asked <- struct{}{}
			}
		}))
		t.Cleanup(srv.Close)
		loop, err := StartLoop("Net Switch " + name)
		if err != nil {
			t.Fatalf("StartLoop: %v", err)
		}
		t.Cleanup(loop.Close)
		win := NewWebView2Window(loop, WebView2Callbacks{
			URL:           func() string { return srv.URL + "/" },
			OnFallback:    func(r string) { fallback <- r },
			UserDataDir:   dir,
			OffscreenTest: true,
		})
		win.browserArgs = browserArgs
		if err := win.Open(""); err != nil {
			t.Fatalf("Open %s: %v", name, err)
		}
		return win, asked, fallback
	}

	// Any other settings will do. Without the proxy setting this window would
	// wait for the search the newer one turns off.
	old, oldAsked, oldFallback := open("older window", webviewBrowserArgs+" --net-switch-older-window")
	select {
	case <-oldAsked:
	case r := <-oldFallback:
		t.Fatalf("the older window fell back: %s", r)
	case <-time.After(browserStart):
		t.Fatalf("the older window never asked for its page: %s", startStage(old))
	}

	win, asked, fallback := open("newer window", webviewBrowserArgs)
	select {
	case <-asked:
		t.Fatal("the newer window opened beside one with other settings, so this test proves nothing")
	case r := <-fallback:
		t.Fatalf("the newer window gave up while the older one was open: %s", r)
	case <-time.After(2 * time.Second):
	}
	old.Close()
	select {
	case <-asked:
	case r := <-fallback:
		t.Fatalf("the newer window gave up after the older one closed: %s", r)
	case <-time.After(browserStart):
		t.Fatalf("the newer window never asked for its page: %s", startStage(win))
	}
	exitWatch := watchWebViewBrowserExit(t, win)
	defer exitWatch.close(t)
	exitWatch.waitForController(t)
}

// browserStart is how long WebView2's own program may take to start and ask for
// the page. On a machine whose processors other tests fill, 20 s was too short
// twice (2026-12-16 and 12-25, "browser ready = false"). A proxy search, which
// cost real windows 21 s, is looked for by its switch, not by the time.
const browserStart = time.Minute

// startStage says how far WebView2 got, for a test that gave up on its page.
func startStage(win *WebView2Window) (stage string) {
	_ = win.loop.Do(func() error {
		stage = fmt.Sprintf("environment ready = %v, browser ready = %v", win.env != 0, win.webview != 0)
		return nil
	})
	return stage
}

func commandLineOf(t *testing.T, pid uint32) string {
	t.Helper()
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatalf("open browser process %d: %v", pid, err)
	}
	defer windows.CloseHandle(process)
	buf := make([]uint64, 8192) // the text follows its header, which wants 8-byte alignment
	var size uint32
	if err := windows.NtQueryInformationProcess(process, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)*8), &size); err != nil {
		t.Fatalf("command line of browser process %d: %v", pid, err)
	}
	return (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String()
}

// These IIDs and vtable slots are from the pinned WebView2 1.0.4314.35 header.
// BrowserProcessExited covers the entire browser process group, including
// children which can still write the profile after the controller is closed.
// https://learn.microsoft.com/microsoft-edge/webview2/concepts/process-related-events
type webViewBrowserExitWatch struct {
	window *WebView2Window
	env    uintptr
	token  int64
	pid    uint32
	exited chan uint32
}

func watchWebViewBrowserExit(t *testing.T, window *WebView2Window) *webViewBrowserExitWatch {
	t.Helper()
	w := &webViewBrowserExitWatch{window: window, exited: make(chan uint32, 8)}
	err := window.loop.Do(func() error {
		w.env = comQueryInterface(window.env, mustGUID("{319e423d-e0d7-4b8d-9254-ae9475de9b17}"))
		if w.env == 0 {
			return fmt.Errorf("ICoreWebView2Environment5 is unavailable")
		}
		handler := newCOMCallback(mustGUID("{fa504257-a216-4911-a860-fe8825712861}"), func(_, args uintptr) {
			var pid uint32
			if hr := comCall1(args, 4, uintptr(unsafe.Pointer(&pid))); int32(hr) >= 0 {
				select {
				case w.exited <- pid:
				default:
				}
			}
		})
		defer comRelease(handler)
		if hr := comCall2(w.env, 12, handler, uintptr(unsafe.Pointer(&w.token))); int32(hr) < 0 {
			comRelease(w.env)
			w.env = 0
			return fmt.Errorf("add_BrowserProcessExited: 0x%08x", uint32(hr))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *webViewBrowserExitWatch) waitForController(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		ready := false
		err := w.window.loop.Do(func() error {
			if w.window.initializing || w.window.webview == 0 {
				return nil
			}
			if hr := comCall1(w.window.webview, 37, uintptr(unsafe.Pointer(&w.pid))); int32(hr) < 0 || w.pid == 0 {
				return fmt.Errorf("get_BrowserProcessId: 0x%08x pid=%d", uint32(hr), w.pid)
			}
			ready = true
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if ready {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("WebView2 controller recreation did not complete")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (w *webViewBrowserExitWatch) close(t *testing.T) {
	t.Helper()
	defer func() {
		if err := w.window.loop.Do(func() error {
			hr := comCall1(w.env, 13, uintptr(w.token))
			comRelease(w.env)
			if int32(hr) < 0 {
				return fmt.Errorf("remove_BrowserProcessExited: 0x%08x", uint32(hr))
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
	}()
	w.window.Close()
	if w.pid == 0 {
		return // The test failed before observing a recreated controller.
	}
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case pid := <-w.exited:
			if pid == w.pid {
				t.Logf("WEBVIEW2_PROFILE_RELEASED browser_pid=%d browser_process_group_exited=true", pid)
				return
			}
		case <-deadline.C:
			t.Errorf("WebView2 browser process group %d did not exit before profile cleanup", w.pid)
			return
		}
	}
}
