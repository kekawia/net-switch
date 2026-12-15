package control

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/apppath"
	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
)

// appLineCore starts routing with Firefox holding one connection on the
// Ethernet line (a1) and none pinned.
func appLineCore(t *testing.T, path string) (*Core, *fakeEngine) {
	t.Helper()
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	connection := engine.Connection{Connection: apps.Connection{ID: "old", Start: clock.Now().Add(-time.Minute).Format(time.RFC3339Nano), Chains: []string{"line-a1"}, Download: 100}}
	connection.Metadata.ProcessPath = path
	e.connections = []engine.Connection{connection}
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	return c, e
}

func appRow(t *testing.T, c *Core, path string) map[string]any {
	t.Helper()
	for _, row := range c.State()["apps"].([]any) {
		if r := row.(map[string]any); r["key"] == apps.AppKey(path) {
			return r
		}
	}
	return nil
}

// Picking a line closes the app's connections on the other line, the way
// the 1.0.2 window's Reconnect did, so the app opens them again on the line
// picked; picking the line they are already on closes nothing.
func TestPickingALineMovesTheAppsConnections(t *testing.T) {
	path := `C:\Apps\Firefox.exe`
	c, e := appLineCore(t, path)
	var closes []engine.CloseRequest
	e.beforeClose = func(r engine.CloseRequest) error { closes = append(closes, r); return nil }
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "line": "a1"}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 0 {
		t.Fatalf("picking the line the app is on closed %+v", closes)
	}
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || !reflect.DeepEqual(closes[0].ConnectionIDs, []string{"old"}) || closes[0].App != "" {
		t.Fatalf("moving to Wi-Fi closed %+v", closes)
	}
	if intents, _ := c.pendingClosures(); len(intents) != 0 {
		t.Fatalf("an acknowledged move left %+v", intents)
	}
}

// With routing off, a line is only saved: nothing is closed.
func TestPickingALineWithRoutingOffClosesNothing(t *testing.T) {
	path := `C:\Apps\Firefox.exe`
	c, e := appLineCore(t, path)
	if err := c.Routing(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	e.beforeClose = func(r engine.CloseRequest) error { t.Fatalf("closed %+v with routing off", r); return nil }
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "line": "b2"}); err != nil {
		t.Fatal(err)
	}
}

// Cutting an app off saves it, has the engine refuse its new connections,
// closes every open one by the app, and keeps its row listed once it has no
// connections left; picking a line turns it back on.
func TestCuttingAnAppOff(t *testing.T) {
	path := `C:\Apps\Firefox.exe`
	c, e := appLineCore(t, path)
	var closes []engine.CloseRequest
	e.beforeClose = func(r engine.CloseRequest) error { closes = append(closes, r); return nil }
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "block": true}); err != nil {
		t.Fatal(err)
	}
	if got := e.Snapshot().Policy.BlockedApps; !reflect.DeepEqual(got, []string{path}) {
		t.Fatalf("applied policy cuts off %v", got)
	}
	native, err := engine.NativeRevision(engine.Revision{Number: 1, Policy: e.Snapshot().Policy}, apppath.Windows)
	if err != nil || !reflect.DeepEqual(native.Config.BlockedApps, []string{apppath.Normalize(path, apppath.Windows)}) {
		t.Fatalf("engine policy cuts off %v (%v)", native.Config.BlockedApps, err)
	}
	if len(closes) != 1 || closes[0].App != path || len(closes[0].ConnectionIDs) != 0 {
		t.Fatalf("cutting off closed %+v", closes)
	}
	e.connections = nil
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if row := appRow(t, c, path); row == nil || row["blocked"] != true {
		t.Fatalf("cut-off row: %+v", row)
	}
	// Asking again changes nothing and closes nothing more.
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "block": true}); err != nil || len(closes) != 1 {
		t.Fatalf("second cut-off: %v, %d closes", err, len(closes))
	}
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "line": nil}); err != nil {
		t.Fatal(err)
	}
	if got := e.Snapshot().Policy.BlockedApps; got != nil {
		t.Fatalf("Shared left the app cut off: %v", got)
	}
	if _, saved := c.values["blockedApps"]; saved {
		t.Fatal("an empty cut-off list was saved")
	}
	if row := appRow(t, c, path); row != nil && row["blocked"] != nil {
		t.Fatalf("turned-on row: %+v", row)
	}
}

func TestCutOffCanBeTurnedOffWithoutPickingALine(t *testing.T) {
	path := `C:\Apps\Firefox.exe`
	c, e := appLineCore(t, path)
	for _, on := range []bool{true, false} {
		if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "block": on}); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.Snapshot().Policy.BlockedApps; got != nil {
		t.Fatalf("still cut off: %v", got)
	}
}

// A cut-off whose closing failed is tried again only while the app is cut off:
// once it is back on, its connections are wanted.
func TestTurningAnAppBackOnDropsItsUnfinishedCutOff(t *testing.T) {
	for _, back := range []bool{false, true} {
		path := `C:\Apps\Firefox.exe`
		c, e := appLineCore(t, path)
		fail := true
		closes := 0
		e.beforeClose = func(r engine.CloseRequest) error {
			closes++
			if fail {
				return errors.New("engine is busy")
			}
			return nil
		}
		block := func(on bool) {
			if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "block": on}); err != nil {
				t.Fatal(err)
			}
		}
		block(true)
		if intents, _ := c.pendingClosures(); closes != 1 || len(intents) != 1 {
			t.Fatalf("a failed cut-off: %d closes, pending %+v", closes, intents)
		}
		if back {
			block(false)
		}
		fail = false
		c.op.Clock.(*fakeClock).advance(60000)
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		want := 2
		if back {
			want = 1
		}
		if intents, _ := c.pendingClosures(); closes != want || len(intents) != 0 {
			t.Fatalf("turned back on %v: %d closes, want %d; pending %+v", back, closes, want, intents)
		}
	}
}

// Windows services carry Windows Update, time and more for many programs.
func TestWindowsServicesCantBeCutOff(t *testing.T) {
	c, _ := appLineCore(t, `C:\Apps\Firefox.exe`)
	_, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": `C:\Windows\System32\svchost.exe`, "block": true})
	if err == nil || !strings.Contains(err.Error(), "can’t be cut off") {
		t.Fatalf("svchost cut off: %v", err)
	}
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": `C:\Apps\Firefox.exe`, "block": "yes"}); err == nil {
		t.Fatal("a block that isn't true or false was accepted")
	}
}

// The window's theme is saved as dark or light; Like Windows removes it.
func TestThemeSetting(t *testing.T) {
	c, _, _, _ := testCore(t, map[string]any{"lines": testLines()})
	theme := func() any { return c.State()["settings"].(map[string]any)["theme"] }
	if theme() != nil {
		t.Fatal("a new install has a theme saved")
	}
	for _, tc := range []struct{ set, want any }{{"light", "light"}, {"dark", "dark"}, {"system", nil}} {
		if _, err := c.Action(context.Background(), "POST", "/api/settings", map[string]any{"theme": tc.set}); err != nil {
			t.Fatal(err)
		}
		if got := theme(); got != tc.want {
			t.Fatalf("theme %v reads %v", tc.set, got)
		}
	}
	if _, saved := c.values["theme"]; saved {
		t.Fatal("Like Windows was saved")
	}
	if _, err := c.Action(context.Background(), "POST", "/api/settings", map[string]any{"theme": "blue"}); err == nil {
		t.Fatal("an unknown theme was accepted")
	}
}
