package control

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/apppath"
	"github.com/kekawia/net-switch/internal/control/engine"
	"github.com/kekawia/net-switch/internal/engine/policy"
	js "github.com/kekawia/net-switch/internal/jsvalue"
)

func limitAction(c *Core, b map[string]any) error {
	_, err := c.Action(context.Background(), "POST", "/api/app-limit", b)
	return err
}

func TestAppLimitIsSavedAppliedAndShown(t *testing.T) {
	path := `C:\Apps\Firefox.exe`
	c, e := appLineCore(t, path)
	change := func(b map[string]any) {
		t.Helper()
		b["path"] = path
		if err := limitAction(c, b); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(what string, applied []engine.AppLimit, shown string) {
		t.Helper()
		if got := e.Snapshot().Policy.Limits; !reflect.DeepEqual(got, applied) {
			t.Errorf("%s: the engine got %+v, want %+v", what, got, applied)
		}
		if got := fmt.Sprint(stateRows(t, c)[c.appKey(path)]["limit"]); got != shown {
			t.Errorf("%s: the window got %s, want %s", what, got, shown)
		}
	}
	expect("before", nil, "<nil>")
	change(map[string]any{"down": float64(1153434), "up": nil})
	expect("a download limit", []engine.AppLimit{{Path: path, Down: 1153434}}, "map[down:1.153434e+06 on:true up:0]")
	native, err := engine.NativeRevision(engine.Revision{Number: 1, Policy: e.Snapshot().Policy}, apppath.Windows)
	if want := map[string]policy.AppLimit{apppath.Normalize(path, apppath.Windows): {Down: 1153434}}; err != nil || !reflect.DeepEqual(native.Config.AppLimits, want) {
		t.Fatalf("engine policy limits %v (%v)", native.Config.AppLimits, err)
	}
	change(map[string]any{"up": float64(51200)})
	expect("an upload limit instead", []engine.AppLimit{{Path: path, Up: 51200}}, "map[down:0 on:true up:51200]")

	// Off keeps the number, so on again is one click.
	change(map[string]any{"on": false})
	expect("turned off", nil, "map[down:0 on:false up:51200]")
	change(map[string]any{"on": true})
	expect("turned on again", []engine.AppLimit{{Path: path, Up: 51200}}, "map[down:0 on:true up:51200]")

	// An app that isn't running stays listed while it has a saved limit (active
	// or paused) so the limit can be turned back on or cleared; removing both
	// numbers drops the idle app from the list.
	idle := `C:\Games\steam.exe`
	for _, step := range []struct {
		change map[string]any
		listed bool
	}{
		{map[string]any{"path": idle, "down": float64(1 << 20)}, true},
		{map[string]any{"path": idle, "on": false}, true},
		{map[string]any{"path": idle, "on": true}, true},
		{map[string]any{"path": idle, "down": nil, "up": nil}, false},
	} {
		if err := limitAction(c, step.change); err != nil {
			t.Fatal(err)
		}
		if listed := appRow(t, c, idle) != nil; listed != step.listed {
			t.Errorf("after %v the idle app is listed: %v", step.change, listed)
		}
	}

	change(map[string]any{"down": nil, "up": nil})
	if got := e.Snapshot().Policy.Limits; got != nil {
		t.Fatalf("emptied, the engine still has %+v", got)
	}
	if _, saved := c.values["appLimits"]; saved {
		t.Fatal("an empty list of limits was saved")
	}
	change(map[string]any{"down": nil, "up": nil}) // nothing to remove
	expect("emptied", nil, "<nil>")
}

func TestAppLimitMistakes(t *testing.T) {
	path := `C:\Apps\Firefox.exe`
	c, e := appLineCore(t, path)
	const low = "Use 10 KB/s or more."
	lowHere := low + " To stop Firefox completely, cut its internet access above."
	services := `C:\Windows\System32\svchost.exe`
	for _, tc := range []struct {
		body           map[string]any
		message, field string
	}{
		{map[string]any{"path": path, "down": float64(10239)}, lowHere, "down"},
		{map[string]any{"path": path, "down": float64(0)}, lowHere, "down"}, // nothing typed is no limit, 0 isn't
		{map[string]any{"path": path, "down": float64(-1)}, lowHere, "down"},
		{map[string]any{"path": path, "down": "1 MB"}, "Enter only a number, like 500.", "down"},
		{map[string]any{"path": path, "down": float64(1 << 20), "up": float64(1)}, lowHere, "up"},
		{map[string]any{"path": path, "up": float64(maxAppLimit + 1)}, "No line is that fast. Leave it empty for no limit.", "up"},
		{map[string]any{"path": services, "down": float64(1)}, low, "down"},
		{map[string]any{"path": path, "on": true}, "Enter a speed first, then try again.", ""},
		{map[string]any{"path": path, "on": "yes"}, "Choose an app, then try again.", ""},
		{map[string]any{"path": "unknown", "down": float64(1 << 20)}, "Choose an app, then try again.", ""},
		{map[string]any{"down": float64(1 << 20)}, "Choose an app, then try again.", ""},
	} {
		var client *ClientError
		if err := limitAction(c, tc.body); !errors.As(err, &client) || client.Message != tc.message || client.Field != tc.field {
			t.Errorf("%v: %#v, want %q under %q", tc.body, err, tc.message, tc.field)
		}
	}
	if got := e.Snapshot().Policy.Limits; got != nil {
		t.Fatalf("a refused limit reached the engine: %+v", got)
	}
	// Windows services can't be cut off, but they can be limited.
	if err := limitAction(c, map[string]any{"path": services, "down": float64(policy.MinAppLimit)}); err != nil {
		t.Fatal(err)
	}
	if got := e.Snapshot().Policy.Limits; len(got) != 1 || got[0].Down != policy.MinAppLimit {
		t.Fatalf("Windows services: %+v", got)
	}
}

// Connections from before routing don't pass through the engine, so it can't
// hold them to a limit or refuse them: they are closed, once each, and the app
// opens them again through the engine.
func TestConnectionsFromBeforeRoutingDontEscapeALimitOrACutOff(t *testing.T) {
	const steam, discord, services = `C:\Games\steam.exe`, `C:\Apps\Discord.exe`, `C:\Windows\System32\svchost.exe`
	c, _, _, files := testCore(t, map[string]any{"lines": testLines(), "blockedApps": []any{discord}})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.adapters = []map[string]any{{"alias": "Ethernet", "ipv4s": []any{"192.0.2.1"}}}
	// Routing is on since 2026-10-19 12:00.
	before, after := "2026-10-19T11:00:00.0000000Z", "2026-10-19T12:30:00.0000000Z"
	var list []any
	for i, o := range []struct{ path, created string }{{steam, before}, {steam, after}, {discord, before}, {services, before}, {`C:\Apps\Firefox.exe`, before}} {
		list = append(list, map[string]any{
			"id":  fmt.Sprintf("192.0.2.1:%d>198.51.100.10:443|%d|%s", 41000+i, 100+i, o.created),
			"pid": float64(100 + i), "path": o.path, "local": "192.0.2.1", "created": o.created, "processStarted": fmt.Sprint("7:", i), "down": float64(100), "up": float64(20),
		})
	}
	line, err := js.Marshal(map[string]any{"estats": true, "outside": list})
	if err != nil {
		t.Fatal(err)
	}
	closed := func() string {
		t.Helper()
		files.outsideCloses = nil
		if !c.HelperLine(line) {
			t.Fatal("the list of connections was refused")
		}
		pids := []int{}
		for _, call := range files.outsideCloses {
			for _, tuple := range array(call) {
				pids = append(pids, int(js.Number(js.Object(tuple)["pid"])))
			}
		}
		return fmt.Sprint(pids)
	}
	if got := closed(); got != "[102]" {
		t.Errorf("at the start closed %s, want only the cut-off app's", got)
	}
	for _, path := range []string{steam, services} {
		if err := limitAction(c, map[string]any{"path": path, "down": float64(1 << 20)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := closed(); got != "[100]" {
		t.Errorf("after the limits closed %s, want only the limited app's from before routing", got)
	}
	if got := closed(); got != "[]" {
		t.Errorf("closed %s again", got)
	}
}

func TestAppLimitsSurviveAServiceRestart(t *testing.T) {
	files := &memoryFiles{data: map[string][]byte{}}
	b, err := js.Marshal(map[string]any{"lines": testLines()})
	if err != nil {
		t.Fatal(err)
	}
	files.data[filepath.Join("/test", "settings.json")] = b
	clock := &fakeClock{at: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	c, _, _, _ := testCoreWithFilesMode(t, files, clock, true)
	for path, down := range map[string]float64{`C:\Games\steam.exe`: 1 << 20, `C:\Apps\OneDrive.exe`: 200 << 10} {
		if err := limitAction(c, map[string]any{"path": path, "down": down}); err != nil {
			t.Fatal(err)
		}
	}
	if err := limitAction(c, map[string]any{"path": `C:\Apps\OneDrive.exe`, "on": false}); err != nil {
		t.Fatal(err)
	}
	restarted, _, _, _ := testCoreWithFilesMode(t, files, clock, true)
	if got, want := fmt.Sprint(restarted.limitsLocked()), fmt.Sprint(c.limitsLocked()); got != want || len(restarted.limitsLocked()) != 2 {
		t.Fatalf("after the restart: %s, want %s", got, want)
	}
	steam := []engine.AppLimit{{Path: `C:\Games\steam.exe`, Down: 1 << 20}}
	if restarted.pendingRevision == nil || !reflect.DeepEqual(restarted.pendingRevision.Policy.Limits, steam) {
		t.Fatalf("desired revision after the restart: %+v", restarted.pendingRevision)
	}
}

func TestDamagedAppLimitsAreReadAsNone(t *testing.T) {
	c, e, _, files := testCore(t, map[string]any{"lines": testLines(), "appLimits": "1 MB/s"})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.Snapshot().Policy.Limits; got != nil {
		t.Fatalf("limits %+v", got)
	}
	if err := limitAction(c, map[string]any{"path": `C:\Games\steam.exe`, "down": float64(1 << 20)}); err != nil {
		t.Fatal(err)
	}
	if text := savedSettings(t, files); strings.Contains(text, "1 MB/s") || !strings.Contains(text, `"down": 1048576`) && !strings.Contains(text, `"down":1048576`) {
		t.Fatalf("saved %s", text)
	}
}
