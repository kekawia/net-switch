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
	js "github.com/kekawia/net-switch/internal/jsvalue"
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

// On the native engine (AppliedPoint != 0), moving a tracked app with no places
// uses App + NotLine + StartedBeforePoint so flows opened since the last poll
// are closed too; an app with a place keeps ID-based filtering.
func TestNativeMoveUsesAtomicAppNotLineSelector(t *testing.T) {
	path := `C:\Apps\Firefox.exe`
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	e.ackPoint = 10
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn := engine.Connection{Connection: apps.Connection{ID: "old", Start: clock.Now().Add(-time.Minute).Format(time.RFC3339Nano), Chains: []string{"line-a1"}, Download: 100}}
	conn.Metadata.ProcessPath = path
	e.connections = []engine.Connection{conn}
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var closes []engine.CloseRequest
	e.beforeClose = func(r engine.CloseRequest) error { closes = append(closes, r); return nil }

	// Switching to b2 sends atomic App+NotLine with the acknowledged apply point.
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	point := e.Snapshot().AppliedPoint
	if len(closes) != 1 || closes[0].App != path || closes[0].NotLine != "b2" || closes[0].StartedBeforePoint != point || len(closes[0].ConnectionIDs) != 0 {
		t.Fatalf("native move sent %+v, want App=%q NotLine=b2 Point=%d", closes, path, point)
	}

	// Even when tracker hasn't polled a brand-new off-line flow yet (e.connections
	// empty while app stays tracked), changing line still sends atomic App+NotLine.
	e.connections = nil
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	closes = nil
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "line": "a1"}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || closes[0].App != path || closes[0].NotLine != "a1" || closes[0].StartedBeforePoint != e.Snapshot().AppliedPoint {
		t.Fatalf("native move with freshly opened unpolled flow sent %+v", closes)
	}

	// With a place on another line, moving falls back to filtered IDs so place flows survive.
	if err := placesAction(t, c, map[string]any{"path": path, "site": "example.com", "line": "a1"}); err != nil {
		t.Fatal(err)
	}
	e.connections = []engine.Connection{conn}
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	closes = nil
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 0 {
		t.Fatalf("moving an app whose only connection is on its place line closed %+v", closes)
	}
}

// A failed atomic App+NotLine move is dropped if the app is put back on Shared
// or moved to another line before the retry fires.
func TestUndoneAtomicMoveIntentIsDropped(t *testing.T) {
	path := `C:\Apps\Firefox.exe`
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines(), "combine": true})
	e.ackPoint = 5
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn := engine.Connection{Connection: apps.Connection{ID: "old", Start: clock.Now().Add(-time.Minute).Format(time.RFC3339Nano), Chains: []string{"line-a1"}, Download: 100}}
	conn.Metadata.ProcessPath = path
	e.connections = []engine.Connection{conn}
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	fail := true
	closes := 0
	e.beforeClose = func(r engine.CloseRequest) error {
		closes++
		if fail {
			return errors.New("engine busy")
		}
		return nil
	}
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	if intents, _ := c.pendingClosures(); closes != 1 || len(intents) != 1 {
		t.Fatalf("failed move: closes=%d intents=%+v", closes, intents)
	}
	// Put the app back on Shared before the retry runs.
	fail = false
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": path, "line": nil}); err != nil {
		t.Fatal(err)
	}
	clock.advance(60000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if intents, _ := c.pendingClosures(); closes != 1 || len(intents) != 0 {
		t.Fatalf("stale move intent was retried after switching to Shared: closes=%d intents=%+v", closes, intents)
	}
}

// When a line drops and comes back, reconnectable apps pinned to that line move
// back automatically after the settle delay; a brief flap cancels the timer,
// and Windows services and apps pinned elsewhere stay untouched.
func TestPinnedAppMovesBackWhenItsLineRecovers(t *testing.T) {
	pinned := `C:\Apps\IDE.exe`
	other := `C:\Apps\Game.exe`
	services := `C:\Windows\System32\svchost.exe`
	c, e, clock, _ := testCore(t, map[string]any{
		"lines": testLines(),
		"appLines": apps.Pins{
			{Path: pinned, LineID: "b2"},
			{Path: other, LineID: "a1"},
			{Path: services, LineID: "b2"},
		},
	})
	e.ackPoint = 1
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	setWifi := func(up bool) {
		t.Helper()
		status := "Disconnected"
		if up {
			status = "Up"
		}
		net := map[string]any{
			"readAt": float64(clock.Now().UnixMilli()),
			"adapters": []any{
				map[string]any{"alias": "Ethernet", "status": "Up", "gateway": "192.0.2.254", "ipv4s": []any{"192.0.2.1"}},
				map[string]any{"alias": "Wi-Fi", "status": status, "gateway": "192.0.2.253", "ipv4s": []any{"192.0.2.2"}},
			},
			"defaultRoutes": []any{map[string]any{"interfaceAddress": "192.0.2.1"}, map[string]any{"interfaceAddress": "192.0.2.2"}},
		}
		if err := c.ApplyNetwork(context.Background(), net, c.generation, c.networkIssued.Add(1)); err != nil {
			t.Fatal(err)
		}
	}
	makeConn := func(id, path, line string) engine.Connection {
		v := engine.Connection{Connection: apps.Connection{ID: id, Start: clock.Now().Format(time.RFC3339Nano), Chains: []string{"line-" + line}, Download: 500}, TCP: true}
		v.Metadata.ProcessPath = path
		return v
	}
	tick := func(seconds int) {
		t.Helper()
		for range seconds {
			clock.advance(1000)
			if err := c.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
	}
	var closes []engine.CloseRequest
	e.beforeClose = func(r engine.CloseRequest) error { closes = append(closes, r); return nil }

	e.connections = []engine.Connection{
		makeConn("ide-1", pinned, "b2"),
		makeConn("game-1", other, "a1"),
		makeConn("svc-1", services, "b2"),
	}
	tick(2)

	// Wi-Fi drops: pinned apps fail over to Cable (a1).
	setWifi(false)
	e.connections = []engine.Connection{
		makeConn("ide-2", pinned, "a1"),
		makeConn("game-1", other, "a1"),
		makeConn("svc-2", services, "a1"),
	}
	tick(2)
	if c.lanes["b2"].health.Up == nil || *c.lanes["b2"].health.Up {
		t.Fatal("expected Wi-Fi to be down")
	}

	// Wi-Fi comes back briefly (2 s) and drops again: must not move prematurely.
	setWifi(true)
	tick(3)
	if c.lanes["b2"].health.Up == nil || !*c.lanes["b2"].health.Up {
		t.Fatal("expected Wi-Fi back up")
	}
	if len(closes) != 0 {
		t.Fatalf("moved back before settle window: %+v", closes)
	}
	setWifi(false)
	tick(2)
	if len(closes) != 0 {
		t.Fatalf("flap triggered failback: %+v", closes)
	}

	// Wi-Fi comes back and stays up past pinFailbackSettleMS (5 s): IDE moves back atomically, Game & svchost untouched.
	setWifi(true)
	tick(8)
	if len(closes) != 1 || closes[0].App != pinned || closes[0].NotLine != "b2" || closes[0].StartedBeforePoint == 0 {
		t.Fatalf("expected one atomic failback for IDE onto b2, got %+v", closes)
	}
}

// Pre-routing outside TCP connections on the wrong line (for pinned apps) or
// bypassing routing while Combine is active (for Shared apps) are closed once
// automatically on Poll; connections already on the right line, on a place line,
// or owned by Windows services stay open.
func TestBeforeRoutingWrongLineConnectionsCloseAutomatically(t *testing.T) {
	const (
		pinnedWifi  = `C:\Apps\Editor.exe`
		pinnedCable = `C:\Apps\Browser.exe`
		sharedApp   = `C:\Apps\Discord.exe`
		placeApp    = `C:\Apps\Game.exe`
		services    = `C:\Windows\System32\svchost.exe`
	)
	c, _, clock, files := testCore(t, map[string]any{
		"lines":   testLines(),
		"combine": true,
		"appLines": apps.Pins{
			{Path: pinnedWifi, LineID: "b2"},
			{Path: pinnedCable, LineID: "a1"},
			{Path: placeApp, LineID: "b2"},
			{Path: services, LineID: "b2"},
		},
	})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := placesAction(t, c, map[string]any{"path": placeApp, "site": "example.com", "line": "a1"}); err != nil {
		t.Fatal(err)
	}
	c.adapters = []map[string]any{
		{"alias": "Ethernet", "ipv4s": []any{"192.0.2.1"}},
		{"alias": "Wi-Fi", "ipv4s": []any{"192.0.2.2"}},
	}
	// Make sure both lanes are healthy and applied.
	clock.advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := "2026-10-19T11:00:00.0000000Z"
	after := "2026-10-19T12:30:00.0000000Z"
	outside := []any{
		// PID 201: pinnedWifi before routing on Cable (a1) -> MUST close.
		map[string]any{"id": "192.0.2.1:41001>198.51.100.10:443|201|" + before, "pid": float64(201), "path": pinnedWifi, "local": "192.0.2.1", "created": before, "processStarted": "7:1", "down": float64(100), "up": float64(10)},
		// PID 202: pinnedWifi before routing already on Wi-Fi (b2) -> keep.
		map[string]any{"id": "192.0.2.2:41002>198.51.100.10:443|202|" + before, "pid": float64(202), "path": pinnedWifi, "local": "192.0.2.2", "created": before, "processStarted": "7:2", "down": float64(100), "up": float64(10)},
		// PID 203: pinnedCable before routing already on Cable (a1) -> keep.
		map[string]any{"id": "192.0.2.1:41003>198.51.100.10:443|203|" + before, "pid": float64(203), "path": pinnedCable, "local": "192.0.2.1", "created": before, "processStarted": "7:3", "down": float64(100), "up": float64(10)},
		// PID 204: sharedApp before routing on Cable (a1) while Combine is active -> MUST close.
		map[string]any{"id": "192.0.2.1:41004>198.51.100.10:443|204|" + before, "pid": float64(204), "path": sharedApp, "local": "192.0.2.1", "created": before, "processStarted": "7:4", "down": float64(100), "up": float64(10)},
		// PID 205: sharedApp opened AFTER routing -> keep.
		map[string]any{"id": "192.0.2.1:41005>198.51.100.10:443|205|" + after, "pid": float64(205), "path": sharedApp, "local": "192.0.2.1", "created": after, "processStarted": "7:5", "down": float64(100), "up": float64(10)},
		// PID 206: placeApp pinned b2 with place on a1, before routing on a1 -> keep.
		map[string]any{"id": "192.0.2.1:41006>198.51.100.10:443|206|" + before, "pid": float64(206), "path": placeApp, "local": "192.0.2.1", "created": before, "processStarted": "7:6", "down": float64(100), "up": float64(10)},
		// PID 207: svchost pinned b2, before routing on a1 -> keep (not reconnectable).
		map[string]any{"id": "192.0.2.1:41007>198.51.100.10:443|207|" + before, "pid": float64(207), "path": services, "local": "192.0.2.1", "created": before, "processStarted": "7:7", "down": float64(100), "up": float64(10)},
	}
	payload, err := js.Marshal(map[string]any{"estats": true, "outside": outside})
	if err != nil {
		t.Fatal(err)
	}
	files.outsideCloses = nil
	if !c.HelperLine(payload) {
		t.Fatal("HelperLine rejected payload")
	}
	if len(files.outsideCloses) != 0 {
		t.Fatalf("HelperLine closed outside connections synchronously before Poll: %+v", files.outsideCloses)
	}
	clock.advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	closedPIDs := map[int]bool{}
	for _, call := range files.outsideCloses {
		for _, tuple := range array(call) {
			closedPIDs[int(js.Number(js.Object(tuple)["pid"]))] = true
		}
	}
	want := map[int]bool{201: true, 204: true}
	if !reflect.DeepEqual(closedPIDs, want) {
		t.Fatalf("Poll closed outside PIDs %v, want %v", closedPIDs, want)
	}
	// Each pre-routing socket is attempted only once.
	files.outsideCloses = nil
	clock.advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(files.outsideCloses) != 0 {
		t.Fatalf("Poll re-closed already-attempted outside connections: %+v", files.outsideCloses)
	}
}

// With Combine off, unpinned apps that failed over to a backup line when the
// main line dropped must fail back to the main line once it settles.
func TestUnpinnedAppFailsBackWhenCombineIsOff(t *testing.T) {
	app := `C:\Apps\Browser.exe`
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines(), "combine": false})
	e.ackPoint = 1
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	setCable := func(up bool) {
		t.Helper()
		status := "Disconnected"
		if up {
			status = "Up"
		}
		net := map[string]any{
			"readAt": float64(clock.Now().UnixMilli()),
			"adapters": []any{
				map[string]any{"alias": "Ethernet", "status": status, "gateway": "192.0.2.254", "ipv4s": []any{"192.0.2.1"}},
				map[string]any{"alias": "Wi-Fi", "status": "Up", "gateway": "192.0.2.253", "ipv4s": []any{"192.0.2.2"}},
			},
			"defaultRoutes": []any{map[string]any{"interfaceAddress": "192.0.2.1"}, map[string]any{"interfaceAddress": "192.0.2.2"}},
		}
		if err := c.ApplyNetwork(context.Background(), net, c.generation, c.networkIssued.Add(1)); err != nil {
			t.Fatal(err)
		}
	}
	makeConn := func(id, line string) engine.Connection {
		v := engine.Connection{Connection: apps.Connection{ID: id, Start: clock.Now().Format(time.RFC3339Nano), Chains: []string{"line-" + line}, Download: 500}, TCP: true}
		v.Metadata.ProcessPath = app
		return v
	}
	var closes []engine.CloseRequest
	e.beforeClose = func(r engine.CloseRequest) error { closes = append(closes, r); return nil }

	e.connections = []engine.Connection{makeConn("c1", "a1")}
	clock.advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Cable drops; unpinned app moves to Wi-Fi (b2).
	setCable(false)
	e.connections = []engine.Connection{makeConn("c2", "b2")}
	for range 2 {
		clock.advance(1000)
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// Cable recovers and settles: unpinned app must move back to Cable (a1).
	setCable(true)
	for range 8 {
		clock.advance(1000)
		if err := c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(closes) != 1 || closes[0].App != app || closes[0].NotLine != "a1" {
		t.Fatalf("expected unpinned app to fail back to a1 when Combine is off, got %+v", closes)
	}
}

// Turning Combine off moves unpinned apps' existing connections off secondary
// lines back onto the main line.
func TestTurningCombineOffMovesUnpinnedAppsToMainLine(t *testing.T) {
	app := `C:\Apps\Browser.exe`
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines(), "combine": true})
	e.ackPoint = 5
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn := engine.Connection{Connection: apps.Connection{ID: "wifi-1", Start: clock.Now().Format(time.RFC3339Nano), Chains: []string{"line-b2"}, Download: 100}}
	conn.Metadata.ProcessPath = app
	e.connections = []engine.Connection{conn}
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var closes []engine.CloseRequest
	e.beforeClose = func(r engine.CloseRequest) error { closes = append(closes, r); return nil }

	if _, err := c.Action(context.Background(), "POST", "/api/combine", map[string]any{"on": false}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || closes[0].App != app || closes[0].NotLine != "a1" {
		t.Fatalf("turning Combine off did not move unpinned app back to main line: %+v", closes)
	}
}

// In ServiceMode, reordering lines, removing a line, and toggling strict move
// existing connections immediately instead of stranding them on the old line.
func TestLineOrderRemoveAndStrictMoveExistingConnections(t *testing.T) {
	ctx := context.Background()
	app := `C:\Apps\Browser.exe`
	c, e, clock, _ := newServiceCoreForVPNProxy(t)
	e.ackPoint = 5
	if _, err := c.Action(ctx, "POST", "/api/combine", map[string]any{"on": false}); err != nil {
		t.Fatal(err)
	}
	if err := c.Routing(ctx, true); err != nil {
		t.Fatal(err)
	}
	makeConn := func(id, line string) engine.Connection {
		v := engine.Connection{Connection: apps.Connection{ID: id, Start: clock.Now().Format(time.RFC3339Nano), Chains: []string{"line-" + line}, Download: 100}, Lane: line}
		v.Metadata.ProcessPath = app
		return v
	}
	e.connections = []engine.Connection{makeConn("c1", "a1")}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	var closes []engine.CloseRequest
	e.beforeClose = func(r engine.CloseRequest) error { closes = append(closes, r); return nil }

	// 1. Reorder b2 ahead of a1 -> unpinned app moves from a1 to b2.
	if _, err := c.Action(ctx, "POST", "/api/lines/order", map[string]any{"ids": []any{"b2", "a1"}}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || closes[0].App != app || closes[0].NotLine != "b2" {
		t.Fatalf("line reorder did not move unpinned app to new main line b2: %+v", closes)
	}

	// 2. Toggle strict=true on a1 while Combine stays on with 3 lines -> unpinned
	// app's non-place connections on a1 close so it leaves the chosen-only line.
	netScan := map[string]any{
		"readAt": float64(c.now()),
		"adapters": []any{
			map[string]any{"alias": "Ethernet", "status": "Up", "gateway": "192.0.2.254", "ipv4s": []any{"192.0.2.1"}},
			map[string]any{"alias": "Wi-Fi", "status": "Up", "gateway": "192.0.2.253", "ipv4s": []any{"192.0.2.2"}},
			map[string]any{"alias": "Hotspot", "status": "Up", "gateway": "192.0.2.252", "ipv4s": []any{"192.0.2.3"}},
		},
		"defaultRoutes": []any{
			map[string]any{"interfaceAddress": "192.0.2.1"},
			map[string]any{"interfaceAddress": "192.0.2.2"},
			map[string]any{"interfaceAddress": "192.0.2.3"},
		},
	}
	if err := c.ApplyNetwork(ctx, netScan, c.generation, c.networkIssued.Add(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Action(ctx, "POST", "/api/lines/add", map[string]any{"alias": "Hotspot", "label": "Hotspot"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Action(ctx, "POST", "/api/combine", map[string]any{"on": true}); err != nil {
		t.Fatal(err)
	}
	closes = nil
	e.connections = []engine.Connection{makeConn("c-strict", "a1")}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Action(ctx, "POST", "/api/lines/update", map[string]any{"id": "a1", "strict": true}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || !reflect.DeepEqual(closes[0].ConnectionIDs, []string{"c-strict"}) {
		t.Fatalf("setting strict=true while combining did not move unpinned flow off a1: %+v", closes)
	}

	// 3. Remove a1 while a flow is still on a1 -> closes flows on removed line a1.
	closes = nil
	e.connections = []engine.Connection{makeConn("c2", "a1")}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Action(ctx, "POST", "/api/lines/remove", map[string]any{"id": "a1"}); err != nil {
		t.Fatal(err)
	}
	foundLineClose := false
	for _, r := range closes {
		if r.Line == "a1" && r.StartedBeforePoint != 0 {
			foundLineClose = true
		}
	}
	if !foundLineClose {
		t.Fatalf("removing line a1 did not close active flows on a1: %+v", closes)
	}
}

// With an exclude-mode VPN saved after physical lines, unpinned apps' default
// home line is the VPN (policyLinesLocked[0]), not raw items[0].
func TestExcludeModeVPNUsesVPNAsDefaultHomeLine(t *testing.T) {
	ctx := context.Background()
	app := `C:\Apps\Browser.exe`
	c, e, clock, files := newServiceCoreForVPNProxy(t)
	e.ackPoint = 5
	if err := c.Routing(ctx, true); err != nil {
		t.Fatal(err)
	}
	netScan := map[string]any{
		"readAt": float64(c.now()),
		"adapters": []any{
			map[string]any{"alias": "Ethernet", "status": "Up", "gateway": "192.0.2.254", "ipv4s": []any{"192.0.2.1"}},
			map[string]any{"alias": "Wi-Fi", "status": "Up", "gateway": "192.0.2.253", "ipv4s": []any{"192.0.2.2"}},
		},
		"defaultRoutes": []any{
			map[string]any{"interfaceAddress": "192.0.2.1"},
			map[string]any{"interfaceAddress": "192.0.2.2"},
		},
		"vpnAdapters": []any{
			map[string]any{"alias": "Mullvad", "status": "Up", "ipv4": "10.64.0.2", "ipv4s": []any{"10.64.0.2"}, "hasDefaultRoute": true},
		},
	}
	if err := c.ApplyNetwork(ctx, netScan, c.generation, c.networkIssued.Add(1)); err != nil {
		t.Fatal(err)
	}
	vpnID := e.Snapshot().Policy.Lines[0].ID
	if !e.Snapshot().Policy.Lines[0].VPN {
		t.Fatalf("expected VPN at Policy.Lines[0], got %+v", e.Snapshot().Policy.Lines)
	}
	// Pin app to Cable (a1), put a connection on a1, then unpin so it goes through the VPN.
	if _, err := c.Action(ctx, "POST", "/api/app-line", map[string]any{"path": app, "line": "a1"}); err != nil {
		t.Fatal(err)
	}
	conn := engine.Connection{Connection: apps.Connection{ID: "c1", Start: clock.Now().Format(time.RFC3339Nano), Chains: []string{"line-a1"}, Download: 100}, Lane: "a1"}
	conn.Metadata.ProcessPath = app
	e.connections = []engine.Connection{conn}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	var closes []engine.CloseRequest
	failOnce := true
	e.beforeClose = func(r engine.CloseRequest) error {
		closes = append(closes, r)
		if failOnce {
			failOnce = false
			return errors.New("busy")
		}
		return nil
	}
	if _, err := c.Action(ctx, "POST", "/api/app-line", map[string]any{"path": app, "line": nil}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || closes[0].App != app || closes[0].NotLine != vpnID {
		t.Fatalf("unpinning onto exclude-mode VPN sent %+v, want NotLine=%s", closes, vpnID)
	}
	// Retry in finishClosures must NOT treat the VPN target as undone.
	clock.advance(60000)
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 2 || closes[1].NotLine != vpnID {
		t.Fatalf("finishClosures dropped VPN move retry as undone: %+v", closes)
	}
	// Pre-routing Cable connection for an unpinned app must close onto the VPN.
	before := "2026-10-19T11:00:00.0000000Z"
	payload, _ := js.Marshal(map[string]any{"estats": true, "outside": []any{
		map[string]any{"id": "192.0.2.1:41001>198.51.100.10:443|301|" + before, "pid": float64(301), "path": app, "local": "192.0.2.1", "created": before, "processStarted": "7:1", "down": float64(100), "up": float64(10)},
	}})
	files.outsideCloses = nil
	c.HelperLine(payload)
	clock.advance(1000)
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(files.outsideCloses) == 0 {
		t.Fatal("earlierWrongLineMovesLocked left pre-routing Cable connection leaking outside exclude-mode VPN")
	}
	// Switching VPN from onlyChosen=true back to onlyChosen=false moves unpinned
	// apps off physical lines onto the VPN.
	if _, err := c.Action(ctx, "POST", "/api/lines/update", map[string]any{"id": vpnID, "onlyChosen": true}); err != nil {
		t.Fatal(err)
	}
	closes = nil
	e.connections = []engine.Connection{conn}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Action(ctx, "POST", "/api/lines/update", map[string]any{"id": vpnID, "onlyChosen": false}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || closes[0].App != app || closes[0].NotLine != vpnID {
		t.Fatalf("toggling VPN onlyChosen=false did not move unpinned app onto VPN: %+v", closes)
	}
}
