//go:build windows

package host

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/desktop"
)

// TestDesktopTrial runs the real tray icon, its panel and the window on the
// demo server's state, to try them by hand beside an installed Net Switch
// without touching it: clicks, dragging and resizing, the snap layouts menu,
// both themes. Quit in the panel ends it. With dev/demo-server.mjs running:
//
//	$env:NETSWITCH_WEBVIEW2_LOADER_DIR = '<folder with the pinned WebView2Loader.dll>'
//	$env:NETSWITCH_DESKTOP_TRIAL_URL = 'http://127.0.0.1:47841'
//	go test -run TestDesktopTrial -timeout 0 ./internal/desktop/host/
func TestDesktopTrial(t *testing.T) {
	address := os.Getenv("NETSWITCH_DESKTOP_TRIAL_URL")
	if address == "" {
		t.Skip("NETSWITCH_DESKTOP_TRIAL_URL is not set")
	}
	// Its own settings and browser profile, not the installed app's.
	t.Setenv("LOCALAPPDATA", t.TempDir())
	client, err := desktop.NewClient(address, "demo")
	if err != nil {
		t.Fatal(err)
	}
	var ui desktop.UI
	poll := make(chan struct{}, 1)
	run := func(key string, change func(context.Context) error) {
		ui.SetActionFeedback(key, "")
		go func() {
			message := ""
			if err := change(context.Background()); err != nil {
				message = err.Error()
				var refused *desktop.RequestError
				if errors.As(err, &refused) {
					message = refused.Message
				}
			}
			ui.SetActionFeedback("", message)
			select {
			case poll <- struct{}{}:
			default:
			}
		}()
	}
	quit := make(chan struct{})
	ui = New(desktop.UICallbacks{
		ToggleRouting: func(on bool) {
			run("routing", func(ctx context.Context) error { return client.SetRouting(ctx, on) })
		},
		ToggleCombine: func(on bool) {
			run("combine", func(ctx context.Context) error { return client.SetCombine(ctx, on) })
		},
		SetAppLine: func(path string, line *string) {
			run("app:"+path, func(ctx context.Context) error { return client.SetAppLine(ctx, path, line) })
		},
		FetchIcon: client.FetchIcon,
		Quit: func() {
			ui.SetQuitting()
			time.AfterFunc(2*time.Second, func() { close(quit) })
		},
	})
	ui.SetSession(address, "demo", "")
	ui.ShowWindow("")
	tick := time.NewTicker(desktop.PollInterval)
	defer tick.Stop()
	for {
		state, err := client.FetchState(context.Background())
		ui.UpdateState(state, err == nil)
		select {
		case <-quit:
			ui.Close()
			// The browser lets go of its profile a moment after the window.
			time.Sleep(2 * time.Second)
			return
		case <-tick.C:
		case <-poll:
		}
	}
}
