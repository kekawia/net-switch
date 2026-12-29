package control

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
)

func hideAction(c *Core, path string, hide bool) error {
	_, err := c.Action(context.Background(), "POST", "/api/app-hidden", map[string]any{"path": path, "hidden": hide})
	return err
}

func TestAppHiddenHTTP(t *testing.T) {
	const path = `C:\Apps\Discord\app-1.0.1\Discord.exe`
	c, e := appLineCore(t, path)
	e.connections[0].Download += 400
	e.connections[0].Upload += 100
	c.op.Clock.(*fakeClock).advance(1000)
	if err := c.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := appRow(t, c, path)
	e.calls = nil
	h := &HTTP{Core: c, Port: 47821, Token: "test"}
	post := func(body string, want int) map[string]any {
		t.Helper()
		r := httptest.NewRequest("POST", "http://127.0.0.1:47821/api/app-hidden", strings.NewReader(body))
		r.Header.Set("X-Token", "test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var reply map[string]any
		if w.Code != want || json.Unmarshal(w.Body.Bytes(), &reply) != nil {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		return reply
	}
	for _, body := range []string{
		`{}`, `{"hidden":true}`, `{"path":"unknown","hidden":true}`, `{"path":"   ","hidden":true}`,
		`{"path":"C:\\Other.exe","hidden":true}`, `{"path":123,"hidden":true}`,
		`{"path":"C:\\Apps\\Discord\\app-1.0.1\\Discord.exe","hidden":"yes"}`,
		`{"path":"C:\\Apps\\Discord\\app-1.0.1\\Discord.exe"}`,
	} {
		post(body, 400)
	}
	if c.values["hiddenApps"] != nil {
		t.Fatal("an invalid request changed the list")
	}
	reply := post(`{"path":"C:\\Apps\\Discord\\app-1.0.1\\Discord.exe","hidden":true}`, 200)
	row := reply["apps"].([]any)[0].(map[string]any)
	if row["hidden"] != true || row["lineUp"].(map[string]any)["a1"] != row["rate"].(map[string]any)["up"] || row["rate"].(map[string]any)["up"].(float64) <= 0 {
		t.Fatalf("hidden app response: %v", row)
	}
	for _, hide := range []bool{true, false, false} {
		if err := hideAction(c, `c:\apps\discord\app-1.0.2\discord.exe`, hide); err != nil {
			t.Fatal(err)
		}
		if n := len(c.hiddenAppsLocked()); (hide && n != 1) || (!hide && n != 0) {
			t.Fatal("wrong hidden apps", c.hiddenAppsLocked())
		}
	}
	if after := appRow(t, c, path); !reflect.DeepEqual(after, before) || c.values["hiddenApps"] != nil || len(e.calls) != 0 {
		t.Fatal("showing the app did not restore the row or touched the engine", after, e.calls)
	}
}

func TestAppHiddenServiceRestart(t *testing.T) {
	const path = `C:\Apps\Firefox.exe`
	_, _, clock, files := testCore(t, map[string]any{"lines": testLines()})
	c, e, _, _ := testCoreWithFilesMode(t, files, clock, true)
	ctx := context.Background()
	if err := c.Routing(ctx, true); err != nil {
		t.Fatal(err)
	}
	flow := engine.Connection{Connection: apps.Connection{ID: "test", Chains: []string{"line-a1"}}}
	flow.Metadata.ProcessPath = path
	e.connections = []engine.Connection{flow}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	rev := c.revision
	if err := hideAction(c, path, true); err != nil {
		t.Fatal(err)
	}
	e.connections = nil
	clock.advance(11 * 60 * 1000)
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if c.revision != rev {
		t.Errorf("hiding an app changed routing revision %d to %d", rev, c.revision)
	}
	if row := appRow(t, c, path); row["hidden"] != true {
		t.Fatalf("closed app vanished: %v", row)
	}
	c, _, _, _ = testCoreWithFilesMode(t, files, clock, true)
	if row := appRow(t, c, path); row["hidden"] != true || len(c.hiddenAppsLocked()) != 1 {
		t.Fatalf("after restart: %v", row)
	}
	files.failPrefix = c.op.Journal.File + "."
	if err := hideAction(c, path, false); err == nil || appRow(t, c, path)["hidden"] != true {
		t.Fatal("failed save was not rolled back", err)
	}
	files.failPrefix = c.op.Settings.File + "."
	if err := hideAction(c, path, false); err != nil {
		t.Fatal(err)
	}
	files.failPrefix = ""
	c, _, _, _ = testCoreWithFilesMode(t, files, clock, true)
	if appRow(t, c, path) != nil || c.values["hiddenApps"] != nil {
		t.Fatal("a stale settings copy hid the app again")
	}
}

func TestAppHiddenKeepsOtherChoices(t *testing.T) {
	const path = `C:\Games\Steam.exe`
	c, e := appLineCore(t, path)
	ctx := context.Background()
	for url, body := range map[string]map[string]any{
		"/api/app-line":   {"path": path, "line": "a1"},
		"/api/app-limit":  {"path": path, "down": float64(102400)},
		"/api/app-places": {"path": path, "site": "example.com", "line": "b2"},
	} {
		if _, err := c.Action(ctx, "POST", url, body); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Action(ctx, "POST", "/api/app-line", map[string]any{"path": path, "block": true}); err != nil {
		t.Fatal(err)
	}
	before := appRow(t, c, path)
	e.calls = nil
	for _, hide := range []bool{true, false} {
		if err := hideAction(c, path, hide); err != nil {
			t.Fatal(err)
		}
		row := appRow(t, c, path)
		for _, key := range []string{"line", "limit", "places", "blocked"} {
			if row[key] == nil || !reflect.DeepEqual(row[key], before[key]) {
				t.Errorf("lost %s: %v", key, row)
			}
		}
	}
	if len(e.calls) != 0 {
		t.Fatal("hiding touched the engine", e.calls)
	}
}

func TestAppHiddenUsesLinuxIdentity(t *testing.T) {
	c, e, _, _ := testLinuxCore(t, map[string]any{"lines": testLines(), "hiddenApps": []any{"unknown", 27, ""}})
	ctx := context.Background()
	if err := c.Routing(ctx, true); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"flatpak:org.one.Game", "flatpak:org.two.Game"} {
		flow := engine.Connection{Connection: apps.Connection{ID: id, AppID: id, Chains: []string{"line-a1"}}}
		flow.Metadata.ProcessPath = "/app/bin/game"
		e.connections = append(e.connections, flow)
	}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if err := hideAction(c, "/app/bin/game", true); err == nil {
		t.Fatal("accepted a shared path")
	}
	if err := hideAction(c, "flatpak:org.one.Game", true); err != nil {
		t.Fatal(err)
	}
	rows := stateRows(t, c)
	if len(rows) != 2 || rows["flatpak:org.one.Game"]["hidden"] != true || rows["flatpak:org.two.Game"]["hidden"] != nil {
		t.Fatalf("hid the wrong app: %v", rows)
	}
}
