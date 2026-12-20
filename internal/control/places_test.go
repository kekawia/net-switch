package control

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/control/engine"
	"github.com/kekawia/net-switch/internal/engine/policy"
	js "github.com/kekawia/net-switch/internal/jsvalue"
)

func TestParsePlaceReadsWhatPeopleType(t *testing.T) {
	ports := func(from, to uint16) policy.Place { return policy.Place{PortFrom: from, PortTo: to} }
	for _, c := range []struct {
		site, port string
		want       policy.Place
		err        string
	}{
		{site: "callofduty.com", want: policy.Place{Name: "callofduty.com"}},
		{site: "  *.CallOfDuty.COM. ", want: policy.Place{Name: "callofduty.com"}},
		{site: "https://dl.callofduty.com/files/pack.bin?x=1", want: policy.Place{Name: "dl.callofduty.com"}},
		{site: "callofduty.com:443", want: policy.Place{Name: "callofduty.com", PortFrom: 443, PortTo: 443}},
		{site: "callofduty.com:443", port: "443", want: policy.Place{Name: "callofduty.com", PortFrom: 443, PortTo: 443}},
		{site: "203.0.113.5", want: policy.Place{Prefix: netip.MustParsePrefix("203.0.113.5/32")}},
		{site: "203.0.113.5/24", want: policy.Place{Prefix: netip.MustParsePrefix("203.0.113.0/24")}},
		{site: "2001:db8::5", want: policy.Place{Prefix: netip.MustParsePrefix("2001:db8::5/128")}},
		{site: "[2001:db8::5]:443", want: policy.Place{Prefix: netip.MustParsePrefix("2001:db8::5/128"), PortFrom: 443, PortTo: 443}},
		{site: "[2001:db8::5]", want: policy.Place{Prefix: netip.MustParsePrefix("2001:db8::5/128")}},
		{site: "::ffff:203.0.113.5", want: policy.Place{Prefix: netip.MustParsePrefix("203.0.113.5/32")}},
		{site: "::ffff:203.0.113.0/120", want: policy.Place{Prefix: netip.MustParsePrefix("203.0.113.0/24")}},
		{site: "1.1.1.1", port: " 53 ", want: policy.Place{Prefix: netip.MustParsePrefix("1.1.1.1/32"), PortFrom: 53, PortTo: 53}},
		{port: "443", want: ports(443, 443)},
		{port: "27015-27030", want: ports(27015, 27030)},
		{port: "27015 - 27030", want: ports(27015, 27030)},
		{err: placeWhereError},
		{site: "callofduty", err: placeWhereError},
		{site: "call of duty.com", err: placeWhereError},
		{site: "fe80::1%eth0", err: placeWhereError},
		{site: "::ffff:0:0/80", err: placeWhereError},
		{site: "203.0.113.0/33", err: placeWhereError},
		{site: "https://", err: placeWhereError},
		{site: "callofduty.com:443", port: "80", err: placePortError},
		{port: "0", err: placePortError},
		{port: "70000", err: placePortError},
		{port: "443-80", err: placePortError},
		{port: "https", err: placePortError},
		{site: "callofduty.com:", err: placePortError},
	} {
		got, err := parsePlace(c.site, c.port)
		if c.err != "" {
			// The window marks the box the mistake is in.
			field := "site"
			if c.err == placePortError {
				field = "port"
			}
			var client *ClientError
			if !errors.As(err, &client) || client.Error() != c.err || client.Field != field {
				t.Errorf("%q %q: %#v, want %q under %s", c.site, c.port, err, c.err, field)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q %q: %+v %v, want %+v", c.site, c.port, got, err, c.want)
			continue
		}
		got.Line = "aa"
		if err := policy.CheckPlace(got, map[string]bool{"aa": true}); err != nil {
			t.Errorf("%q %q: the engine refuses %+v: %v", c.site, c.port, got, err)
		}
		// The window shows a place as text the same parser reads back.
		site, port := placeText(got)
		again, err := parsePlace(site, port)
		again.Line = "aa"
		if err != nil || again != got {
			t.Errorf("%+v shows as %q %q, read back as %+v %v", got, site, port, again, err)
		}
	}
}

func placesAction(t *testing.T, c *Core, b map[string]any) error {
	t.Helper()
	_, err := c.Action(context.Background(), "POST", "/api/app-places", b)
	return err
}

func savedSettings(t *testing.T, files *memoryFiles) string {
	t.Helper()
	b, err := files.peekFile(filepath.Join("/test", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAppPlacesAreSavedAppliedAndShown(t *testing.T) {
	c, e, _, files := testCore(t, map[string]any{"lines": testLines()})
	ctx := context.Background()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	// The file as Control writes it, without places.
	if err := c.save(nil); err != nil {
		t.Fatal(err)
	}
	before := savedSettings(t, files)
	game := `C:\Games\Call of Duty\cod.exe`
	if err := placesAction(t, c, map[string]any{"path": game, "site": "callofduty.com", "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	if err := placesAction(t, c, map[string]any{"path": game, "site": "203.0.113.0/24", "port": "443", "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	want := []engine.AppPlaces{{Path: game, Places: []policy.Place{
		{Name: "callofduty.com", Line: "b2"},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), PortFrom: 443, PortTo: 443, Line: "b2"},
	}}}
	if got := e.Snapshot().Policy.Places; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the engine got %+v", got)
	}
	// The game isn't running: its row stays, showing its places.
	row := stateRows(t, c)[apps.AppKey(game)]
	if row == nil || fmt.Sprint(row["places"]) != "[map[line:b2 port: site:callofduty.com] map[line:b2 port:443 site:203.0.113.0/24]]" || row["line"] != nil {
		t.Fatalf("state row %+v", row)
	}
	// The same place again moves it to the other line; the order is kept.
	if err := placesAction(t, c, map[string]any{"path": game, "site": "*.callofduty.com", "line": "a1"}); err != nil {
		t.Fatal(err)
	}
	if got := e.Snapshot().Policy.Places[0].Places; len(got) != 2 || got[0].Line != "a1" || got[1].Line != "b2" {
		t.Fatalf("after moving: %+v", got)
	}
	// Mistakes come back as words for the person.
	for _, b := range []map[string]any{
		{"path": game, "site": "callofduty", "line": "b2"},
		{"path": game, "site": "callofduty.com", "line": "zz"},
		{"path": game, "port": "99999", "line": "b2"},
		{"site": "callofduty.com", "line": "b2"},
	} {
		var client *ClientError
		if err := placesAction(t, c, b); !errors.As(err, &client) {
			t.Fatalf("%v: %v", b, err)
		}
	}
	// Removing every place leaves the saved settings as they were.
	for _, site := range []string{"callofduty.com", "203.0.113.0/24"} {
		port := ""
		if strings.Contains(site, "/") {
			port = "443"
		}
		if err := placesAction(t, c, map[string]any{"path": game, "site": site, "port": port, "remove": true}); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.Snapshot().Policy.Places; got != nil {
		t.Fatalf("the engine still has %+v", got)
	}
	if after := savedSettings(t, files); after != before || strings.Contains(after, "appPlaces") {
		t.Fatalf("settings changed:\n%s\n%s", before, after)
	}
	if _, ok := stateRows(t, c)[apps.AppKey(game)]; ok {
		t.Fatal("an app without places or a pin stayed listed")
	}
	b, err := js.Marshal(c.policyLocked())
	if err != nil || strings.Contains(string(b), "places") {
		t.Fatalf("a policy without places carries the key: %s %v", b, err)
	}
}

func TestAppPlacesFollowTheirLine(t *testing.T) {
	game := `C:\Games\cod.exe`
	saved := []engine.AppPlaces{
		{Path: game, Places: []policy.Place{{Name: "callofduty.com", Line: "b2"}, {PortFrom: 3074, PortTo: 3074, Line: "a1"}}},
		{Path: `C:\Gone\old.exe`, Places: []policy.Place{{Name: "example.com", Line: "zz"}}},
	}
	// At start-up, places on a line that is gone are dropped, as pins are.
	c, e, _, files := testCore(t, map[string]any{"lines": testLines(), "appPlaces": saved})
	if got := c.placesLocked(); len(got) != 1 || len(got[0].Places) != 2 {
		t.Fatalf("after start-up: %+v", got)
	}
	if text := savedSettings(t, files); strings.Contains(text, "example.com") {
		t.Fatalf("settings still hold the gone line's place: %s", text)
	}
	ctx := context.Background()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	// Removing a line takes its places with it.
	if _, err := c.Action(ctx, "POST", "/api/lines/remove", map[string]any{"id": "b2"}); err != nil {
		t.Fatal(err)
	}
	want := []engine.AppPlaces{{Path: game, Places: []policy.Place{{PortFrom: 3074, PortTo: 3074, Line: "a1"}}}}
	if got := c.placesLocked(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("after removing the line: %+v", got)
	}
	if got := e.Snapshot().Policy.Places; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the engine got %+v", got)
	}
}

func TestDamagedPlacesAreRemovedAtStartUp(t *testing.T) {
	c, _, _, files := testCore(t, map[string]any{"lines": testLines(), "appPlaces": "callofduty.com"})
	if got := c.placesLocked(); got != nil {
		t.Fatalf("read %+v", got)
	}
	if text := savedSettings(t, files); strings.Contains(text, "appPlaces") {
		t.Fatalf("settings still hold the damaged value: %s", text)
	}
}

func TestAppPlacesKeepTheEngineLimits(t *testing.T) {
	c, _, _, _ := testCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	add := func(app, port int) error {
		return placesAction(t, c, map[string]any{"path": fmt.Sprintf(`C:\Apps\app%d.exe`, app), "port": fmt.Sprint(port), "line": "b2"})
	}
	for port := 1; port <= policy.MaxPlacesPerApp; port++ {
		if err := add(0, port); err != nil {
			t.Fatal(err)
		}
	}
	var client *ClientError
	if err := add(0, 999); !errors.As(err, &client) || !strings.Contains(err.Error(), "up to 50 places") {
		t.Fatalf("the 51st place: %v", err)
	}
	for app := 1; app < policy.MaxPlaces/policy.MaxPlacesPerApp; app++ {
		for port := 1; port <= policy.MaxPlacesPerApp; port++ {
			if err := add(app, port); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := add(9, 1); !errors.As(err, &client) || !strings.Contains(err.Error(), "up to 200 places") {
		t.Fatalf("the 201st place: %v", err)
	}
	// Moving a place to another line is not adding one.
	if err := placesAction(t, c, map[string]any{"path": `C:\Apps\app0.exe`, "port": "1", "line": "a1"}); err != nil {
		t.Fatal(err)
	}
}

// The service commits settings through its recovery journal before the
// settings file; a restart restores the places from it and from the desired
// revision the engine is handed back.
func TestAppPlacesSurviveAServiceRestart(t *testing.T) {
	files := &memoryFiles{data: map[string][]byte{}}
	b, err := js.Marshal(map[string]any{"lines": testLines()})
	if err != nil {
		t.Fatal(err)
	}
	files.data[filepath.Join("/test", "settings.json")] = b
	clock := &fakeClock{at: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
	c, _, _, _ := testCoreWithFilesMode(t, files, clock, true)
	if err := placesAction(t, c, map[string]any{"path": `C:\Games\cod.exe`, "site": "dl.callofduty.com", "port": "443", "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprint([]engine.AppPlaces{{Path: `C:\Games\cod.exe`, Places: []policy.Place{{Name: "dl.callofduty.com", PortFrom: 443, PortTo: 443, Line: "b2"}}}})
	restarted, _, _, _ := testCoreWithFilesMode(t, files, clock, true)
	if got := fmt.Sprint(restarted.placesLocked()); got != want {
		t.Fatalf("settings after the restart: %s", got)
	}
	if restarted.pendingRevision == nil || fmt.Sprint(restarted.pendingRevision.Policy.Places) != want {
		t.Fatalf("desired revision after the restart: %+v", restarted.pendingRevision)
	}
}

// The window learns which box a mistake is in, so that box turns red.
func TestPlaceMistakeNamesItsBox(t *testing.T) {
	c, _, _, _ := testCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := &HTTP{Core: c, Port: 47821, Token: "test"}
	for body, want := range map[string]string{
		`{"path":"C:\\Games\\cod.exe","site":"callofduty","line":"b2"}`:               `{"error":"` + placeWhereError + `","field":"site"}`,
		`{"path":"C:\\Games\\cod.exe","port":"99999","line":"b2"}`:                    `{"error":"` + placePortError + `","field":"port"}`,
		`{"path":"C:\\Games\\cod.exe","site":"callofduty.com","line":"zz"}`:           `{"error":"That line isn’t there any more."}`,
		`{"path":"C:\\Games\\cod.exe","site":"callofduty.com","port":"","line":"b2"}`: ``,
	} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:47821/api/app-places", strings.NewReader(body))
		r.Header.Set("X-Token", "test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if want == "" {
			if w.Code != 200 {
				t.Fatalf("%s: %d %s", body, w.Code, w.Body)
			}
			continue
		}
		if got := strings.TrimSpace(w.Body.String()); w.Code != 400 || got != want {
			t.Errorf("%s: %d %s, want %s", body, w.Code, got, want)
		}
	}
}

// Reconnect closes an app's connections that aren't where it belongs; those
// on its places' line are, so they stay open.
func TestReconnectLeavesConnectionsToPlacesOpen(t *testing.T) {
	path := `C:\Games\cod.exe`
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines(), "appLines": apps.Pins{{Path: path, LineID: "a1"}}})
	ctx := context.Background()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := placesAction(t, c, map[string]any{"path": path, "site": "callofduty.com", "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	connection := func(id, line string) engine.Connection {
		x := engine.Connection{Connection: apps.Connection{ID: id, Start: clock.Now().Add(-time.Minute).Format(time.RFC3339Nano), Chains: []string{"line-" + line}, Download: 100}}
		x.Metadata.ProcessPath = path
		return x
	}
	e.connections = []engine.Connection{connection("game", "a1"), connection("download", "b2")}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	var closing []string
	e.beforeClose = func(r engine.CloseRequest) error {
		closing = append(closing, r.ConnectionIDs...)
		return nil
	}
	if _, err := c.reconnect(ctx, apps.AppKey(path)); err != nil || closing != nil {
		t.Fatalf("reconnect closed %v (%v)", closing, err)
	}
	// Without the place, the same connection is off the app's line.
	if err := placesAction(t, c, map[string]any{"path": path, "site": "callofduty.com", "remove": true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.reconnect(ctx, apps.AppKey(path)); err != nil || !reflect.DeepEqual(closing, []string{"download"}) {
		t.Fatalf("reconnect closed %v (%v)", closing, err)
	}
}

func TestLinuxSandboxPathGetsNoNewPlace(t *testing.T) {
	c, _, _, _ := testLinuxCore(t, map[string]any{"lines": testLines()})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var client *ClientError
	err := placesAction(t, c, map[string]any{"path": "/snap/foo/123/bin/foo", "site": "callofduty.com", "line": "b2"})
	if !errors.As(err, &client) || !strings.Contains(err.Error(), "sandboxed app") {
		t.Fatalf("got %v", err)
	}
	if err := placesAction(t, c, map[string]any{"path": "snap:foo", "site": "callofduty.com", "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	if got := c.placesLocked(); len(got) != 1 || got[0].Path != "snap:foo" {
		t.Fatalf("saved %+v", got)
	}
}

// Adding, changing, or removing a place rule moves matching native flows
// immediately without disturbing the app's other connections.
func TestChangingOrRemovingPlaceMovesMatchingFlowsOnly(t *testing.T) {
	ctx := context.Background()
	app := `C:\Apps\Browser.exe`
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines(), "appLines": apps.Pins{{Path: app, LineID: "a1"}}})
	e.ackPoint = 5
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	discord := engine.Connection{
		Connection:  apps.Connection{ID: "discord", Start: clock.Now().Format(time.RFC3339Nano), Chains: []string{"line-a1"}, Download: 100},
		Lane:        "a1",
		Destination: netip.MustParseAddrPort("198.51.100.10:443"),
		Name:        "gateway.discord.com",
	}
	discord.Metadata.ProcessPath = app
	other := engine.Connection{
		Connection:  apps.Connection{ID: "other", Start: clock.Now().Format(time.RFC3339Nano), Chains: []string{"line-a1"}, Download: 100},
		Lane:        "a1",
		Destination: netip.MustParseAddrPort("198.51.100.20:443"),
		Name:        "example.com",
	}
	other.Metadata.ProcessPath = app
	e.connections = []engine.Connection{discord, other}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	var closes []engine.CloseRequest
	e.beforeClose = func(r engine.CloseRequest) error { closes = append(closes, r); return nil }

	// Add place discord.com -> b2: closes ONLY discord flow.
	if err := placesAction(t, c, map[string]any{"path": app, "site": "discord.com", "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || !reflect.DeepEqual(closes[0].ConnectionIDs, []string{"discord"}) {
		t.Fatalf("adding place closed %+v, want [discord]", closes)
	}

	// Now discord is on b2 as a Place flow, and a regular flow is also on a1.
	// Moving the app from a1 -> b2? Reverse: put place discord.com -> a1, keep
	// discord (Place=true) + other (Place=false) on a1, and pin app to b2:
	// native move must send atomic App+NotLine=b2 (which skips Place flows in table.go).
	if err := placesAction(t, c, map[string]any{"path": app, "site": "discord.com", "line": "a1"}); err != nil {
		t.Fatal(err)
	}
	discord.Place = true
	e.connections = []engine.Connection{discord, other}
	if err := c.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	closes = nil
	if _, err := c.Action(ctx, "POST", "/api/app-line", map[string]any{"path": app, "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || closes[0].App != app || closes[0].NotLine != "b2" {
		t.Fatalf("moving app with a place rule on a1 sent %+v, want atomic App+NotLine=b2", closes)
	}

	// Removing the place rule discord.com -> a1 moves discord onto b2.
	closes = nil
	if err := placesAction(t, c, map[string]any{"path": app, "site": "discord.com", "remove": true}); err != nil {
		t.Fatal(err)
	}
	if len(closes) != 1 || !reflect.DeepEqual(closes[0].ConnectionIDs, []string{"discord"}) {
		t.Fatalf("removing place closed %+v, want [discord]", closes)
	}
}

// When a place's line drops and later recovers, failed-over place flows move back.
func TestPlaceFlowFailsBackWhenItsLineRecovers(t *testing.T) {
	ctx := context.Background()
	app := `C:\Apps\Browser.exe`
	c, e, clock, _ := testCore(t, map[string]any{"lines": testLines(), "appLines": apps.Pins{{Path: app, LineID: "a1"}}})
	e.ackPoint = 5
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := placesAction(t, c, map[string]any{"path": app, "site": "discord.com", "line": "b2"}); err != nil {
		t.Fatal(err)
	}
	setWifi := func(up bool) {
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
		if err := c.ApplyNetwork(ctx, net, c.generation, c.networkIssued.Add(1)); err != nil {
			t.Fatal(err)
		}
	}
	// Wi-Fi drops; discord place flow has Lane="b2", Place=true, Line="a1".
	setWifi(false)
	failedOver := engine.Connection{
		Connection: apps.Connection{ID: "discord-failover", Start: clock.Now().Format(time.RFC3339Nano), Chains: []string{"line-a1"}, Download: 100},
		Lane:       "b2",
		Place:      true,
	}
	failedOver.Metadata.ProcessPath = app
	e.connections = []engine.Connection{failedOver}
	for range 2 {
		clock.advance(1000)
		if err := c.Poll(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var closes []engine.CloseRequest
	e.beforeClose = func(r engine.CloseRequest) error { closes = append(closes, r); return nil }
	// Wi-Fi recovers and settles -> discord-failover moves back to b2.
	setWifi(true)
	for range 8 {
		clock.advance(1000)
		if err := c.Poll(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(closes) != 1 || !reflect.DeepEqual(closes[0].ConnectionIDs, []string{"discord-failover"}) {
		t.Fatalf("place flow did not fail back when b2 recovered: %+v", closes)
	}
}
